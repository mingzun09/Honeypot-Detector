#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "hb_internal.h"
#include "hb_raii.hpp"

#include <ctype.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <linux/netlink.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif

namespace {

/* Move-only guard for malloc'd C strings (e.g. from hb_raw_read_file) */
class ScopedMallocStr {
public:
    ScopedMallocStr() noexcept = default;
    explicit ScopedMallocStr(char *p) noexcept : ptr_(p) {}
    ~ScopedMallocStr() noexcept { reset(); }
    ScopedMallocStr(const ScopedMallocStr &) = delete;
    ScopedMallocStr &operator=(const ScopedMallocStr &) = delete;

    char *get() const noexcept { return ptr_; }
    char **addr() noexcept { return &ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }
    void reset(char *p = nullptr) noexcept {
        free(ptr_);
        ptr_ = p;
    }

private:
    char *ptr_ = nullptr;
};

/* RAII guard for OwnedArray<char *> of strdup'd strings */
struct ScopedStrList {
    hb::OwnedArray<char *> items;
    ~ScopedStrList() noexcept { clear(); }
    void clear() noexcept {
        for (size_t i = 0; i < items.size(); ++i) {
            free(items[i]);
        }
        items.reset();
    }
};

/* AUD-01: Runtime Seccomp probe via disposable fork() (never trust spoofable SDK sysprop!). */
static pthread_once_t g_az_seccomp_once = PTHREAD_ONCE_INIT;
static int g_az_statx_allowed = 0;
static int g_az_renameat2_allowed = 0;

static void az_probe_seccomp_once(void) {
    long pg_l = sysconf(_SC_PAGESIZE);
    size_t pg = (pg_l > 0) ? static_cast<size_t>(pg_l) : 4096u;

    hb_statx_t stx_probe;
    memset(&stx_probe, 0, sizeof(stx_probe));
    long stx_ret = 0;
    int stx_rc = hb_fork_safe_syscall(
        pg, __NR_statx,
        static_cast<long>(AT_FDCWD),
        static_cast<long>(reinterpret_cast<uintptr_t>("/proc/self")),
        static_cast<long>(AT_SYMLINK_NOFOLLOW),
        static_cast<long>(HB_STATX_BASIC_STATS),
        static_cast<long>(reinterpret_cast<uintptr_t>(&stx_probe)),
        0,
        &stx_ret
    );
    g_az_statx_allowed = (stx_rc == 0 && stx_ret != -ENOSYS) ? 1 : 0;

    long ren_ret = 0;
    int ren_rc = hb_fork_safe_syscall(
        pg, __NR_renameat2,
        static_cast<long>(AT_FDCWD),
        static_cast<long>(reinterpret_cast<uintptr_t>("")),
        static_cast<long>(AT_FDCWD),
        static_cast<long>(reinterpret_cast<uintptr_t>("")),
        0, 0,
        &ren_ret
    );
    g_az_renameat2_allowed = (ren_rc == 0 && ren_ret != -ENOSYS) ? 1 : 0;
}

static inline bool az_supports_statx() noexcept {
    (void)pthread_once(&g_az_seccomp_once, az_probe_seccomp_once);
    return g_az_statx_allowed != 0;
}

static inline bool az_supports_renameat2() noexcept {
    (void)pthread_once(&g_az_seccomp_once, az_probe_seccomp_once);
    return g_az_renameat2_allowed != 0;
}

/* Alignment- & bounds-safe getdents64 entry decoder */
struct decoded_dirent64_t {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    const char *d_name;
};

static bool decode_dirent64(const hb::CheckedSpan &span, size_t pos,
                            decoded_dirent64_t *out, size_t *next_pos) noexcept {
    constexpr size_t kNameOff = offsetof(hb_dirent64_t, d_name);
    if (!span.in_bounds(pos, kNameOff)) return false;

    uint64_t ino = 0;
    int64_t off = 0;
    uint16_t reclen = 0;
    uint8_t dtype = 0;
    if (!span.read(pos + offsetof(hb_dirent64_t, d_ino), &ino) ||
        !span.read(pos + offsetof(hb_dirent64_t, d_off), &off) ||
        !span.read(pos + offsetof(hb_dirent64_t, d_reclen), &reclen) ||
        !span.read(pos + offsetof(hb_dirent64_t, d_type), &dtype)) {
        return false;
    }
    if (reclen < kNameOff || !span.in_bounds(pos, static_cast<size_t>(reclen))) return false;

    size_t name_max = static_cast<size_t>(reclen) - kNameOff;
    const char *name_ptr = reinterpret_cast<const char *>(span.data() + pos + kNameOff);
    if (strnlen(name_ptr, name_max) >= name_max) return false;

    out->d_ino = ino;
    out->d_off = off;
    out->d_reclen = reclen;
    out->d_type = dtype;
    out->d_name = name_ptr;
    *next_pos = pos + static_cast<size_t>(reclen);
    return true;
}

static bool is_linker_basename(const char *path) noexcept {
    if (!path || !path[0]) return false;
    const char *bn = strrchr(path, '/');
    bn = bn ? (bn + 1) : path;
    return (strcmp(bn, "linker64") == 0 || strcmp(bn, "linker") == 0);
}

/* ============================================================================
 * [B2] LinkerBlockAllocator LIFO Hole + Pure UI-less Closed-Loop Helpers
 * ============================================================================ */
struct dl_stats_t {
    int count;
    unsigned long long adds;
    unsigned long long subs;
    uintptr_t libc_base;
    char linker_path[256];
    uintptr_t linker_base;
};

static int b2_dl_stats_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    auto *st = static_cast<dl_stats_t *>(data);
    st->count++;
    st->adds = info->dlpi_adds;
    st->subs = info->dlpi_subs;
    if (info->dlpi_name) {
        if (strstr(info->dlpi_name, "/libc.so") != nullptr) {
            st->libc_base = static_cast<uintptr_t>(info->dlpi_addr);
        }
        if (is_linker_basename(info->dlpi_name)) {
            snprintf(st->linker_path, sizeof(st->linker_path), "%s", info->dlpi_name);
            st->linker_base = static_cast<uintptr_t>(info->dlpi_addr);
        }
    }
    return 0;
}

static int find_elf_sym_addr(const char *path, uintptr_t base, const char *sym, uintptr_t *out) noexcept {
    hb::ScopedFd fd(static_cast<int>(hb::sys::openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0)));
    if (!fd) return -1;

    struct stat st;
    if (fstat(fd.get(), &st) != 0 ||
        st.st_size < static_cast<off_t>(sizeof(ElfW(Ehdr))) ||
        static_cast<uint64_t>(st.st_size) > 256ULL * 1024ULL * 1024ULL) {
        return -1;
    }
    size_t fsz = static_cast<size_t>(st.st_size);
    hb::ScopedMmap mapped = hb::ScopedMmap::map(nullptr, fsz, PROT_READ, MAP_PRIVATE, fd.get(), 0);
    fd.reset();
    if (!mapped) return -1;

    hb::CheckedSpan span(mapped.bytes(), mapped.size());
    ElfW(Ehdr) eh;
    if (!span.read(0, &eh)) return -1;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        eh.e_ident[EI_CLASS] != HB_ARCH_ELF_CLASS ||
        eh.e_machine != HB_ARCH_ELF_MACHINE ||
        eh.e_shentsize != sizeof(ElfW(Shdr)) ||
        eh.e_shoff == 0 || eh.e_shnum == 0 || eh.e_shnum >= 1024u) {
        return -1;
    }

    size_t sht_bytes = 0;
    if (__builtin_mul_overflow(static_cast<size_t>(eh.e_shnum),
                               static_cast<size_t>(eh.e_shentsize), &sht_bytes) ||
        !span.in_bounds(static_cast<size_t>(eh.e_shoff), sht_bytes)) {
        return -1;
    }

    for (uint16_t i = 0; i < eh.e_shnum; ++i) {
        ElfW(Shdr) sh;
        if (!span.read(static_cast<size_t>(eh.e_shoff) + static_cast<size_t>(i) * sizeof(ElfW(Shdr)), &sh)) {
            continue;
        }
        if (sh.sh_type != SHT_SYMTAB || sh.sh_link >= eh.e_shnum) continue;

        ElfW(Shdr) str_sh;
        if (!span.read(static_cast<size_t>(eh.e_shoff) + static_cast<size_t>(sh.sh_link) * sizeof(ElfW(Shdr)),
                       &str_sh)) {
            continue;
        }
        if (!span.in_bounds(static_cast<size_t>(sh.sh_offset), static_cast<size_t>(sh.sh_size)) ||
            !span.in_bounds(static_cast<size_t>(str_sh.sh_offset), static_cast<size_t>(str_sh.sh_size))) {
            continue;
        }

        hb::CheckedSpan sym_span = span.subspan(static_cast<size_t>(sh.sh_offset), static_cast<size_t>(sh.sh_size));
        hb::CheckedSpan str_span = span.subspan(static_cast<size_t>(str_sh.sh_offset), static_cast<size_t>(str_sh.sh_size));
        size_t n = sym_span.size() / sizeof(ElfW(Sym));
        for (size_t j = 0; j < n; ++j) {
            ElfW(Sym) s;
            if (!sym_span.read(j * sizeof(ElfW(Sym)), &s)) break;
            if (s.st_value == 0) continue;
            if (!str_span.cstr_len(static_cast<size_t>(s.st_name), nullptr)) continue;
            const char *nm = reinterpret_cast<const char *>(str_span.data() + s.st_name);
            if (strcmp(nm, sym) == 0) {
                uintptr_t addr = 0;
                if (__builtin_add_overflow(base, static_cast<uintptr_t>(s.st_value), &addr)) return -1;
                *out = addr;
                return 0;
            }
        }
        break;
    }
    return -1;
}

struct solist_walk_t {
    int verified;
    uintptr_t solist_head;
    size_t next_off;
    size_t base_off;
    int node_count;
    uintptr_t min_node;
    uintptr_t max_node;
    uintptr_t tail_node;
};

static bool try_walk_solist(const hb_proc_snap_t *snap, uintptr_t head, uintptr_t libc_base,
                            size_t next_off, size_t base_off, solist_walk_t *out) noexcept {
    memset(out, 0, sizeof(*out));
    out->solist_head = head;
    out->next_off = next_off;
    out->base_off = base_off;

    uintptr_t cur = head;
    bool found_libc = false;
    int steps = 0;
    while (cur != 0 && steps < 1024) {
        uintptr_t c = hb::arch::strip_data_ptr(cur);
        if (!hb_is_range_readable(snap, c, 256u)) return false;
        const hb_vma_t *v = hb_find_vma(snap, c, 0);
        if (!v || (strstr(v->path, "linker_alloc") == nullptr &&
                   strstr(v->path, "linker64") == nullptr &&
                   !is_linker_basename(v->path) &&
                   strcmp(v->path, "[anon:.bss]") != 0)) {
            if (steps > 0) return false;
        }
        uint8_t node_buf[256];
        if (hb_safe_copy_from_self(reinterpret_cast<const void *>(cur), node_buf, sizeof(node_buf)) != 0) {
            return false;
        }
        if (steps > 0) {
            if (out->min_node == 0 || c < out->min_node) out->min_node = c;
            if (c > out->max_node) out->max_node = c;
        }
        hb::CheckedSpan nspan(node_buf, sizeof(node_buf));
        uintptr_t bval = 0, nxt = 0;
        if (!nspan.read(base_off, &bval) || !nspan.read(next_off, &nxt)) return false;
        if (libc_base != 0 && bval == libc_base) found_libc = true;
        out->tail_node = c;
        out->node_count++;
        steps++;
        if (nxt == cur) return false;
        cur = nxt;
    }
    if (found_libc && steps >= 3 && steps < 1024) {
        out->verified = 1;
        return true;
    }
    return false;
}

static void probe_solist_layout(const hb_proc_snap_t *snap, uintptr_t solist_sym_addr,
                                uintptr_t libc_base, solist_walk_t *out) noexcept {
    memset(out, 0, sizeof(*out));
    if (!hb_is_range_readable(snap, solist_sym_addr, sizeof(uintptr_t))) return;
    uintptr_t head = 0;
    if (hb_safe_copy_from_self(reinterpret_cast<const void *>(solist_sym_addr), &head, sizeof(head)) != 0) {
        return;
    }
    if (!head || !hb_is_range_readable(snap, head, 256u)) return;

#if HB_ARCH_IS_64BIT
    static const size_t k_base_offs[] = { 0x10u, 0x18u, 0x08u };
    static const size_t k_next_offs[] = {
        0x28u, 0x20u, 0x30u, 0x38u, 0x40u, 0x48u, 0x50u, 0x58u, 0x60u
    };
#else
    /* On ARM32 ILP32 (__work_around_b_24465209__), soinfo begins with char old_name_[128] (0x80 bytes)!
     * Probe both old_name_[128]-prefixed offsets AND compact offsets cleanly. */
    static const size_t k_base_offs[] = {
        0x88u, 0x8Cu, 0x84u, 0x90u, 0x08u, 0x0Cu, 0x10u
    };
    static const size_t k_next_offs[] = {
        0x9Cu, 0x98u, 0xA0u, 0xA4u, 0xA8u, 0xACu, 0xB0u, 0xB4u, 0xB8u, 0xBCu, 0xC0u,
        0x18u, 0x1Cu, 0x20u, 0x24u, 0x28u, 0x2Cu, 0x30u
    };
#endif
    for (size_t bi = 0; bi < sizeof(k_base_offs) / sizeof(k_base_offs[0]); ++bi) {
        for (size_t ni = 0; ni < sizeof(k_next_offs) / sizeof(k_next_offs[0]); ++ni) {
            if (try_walk_solist(snap, head, libc_base, k_next_offs[ni], k_base_offs[bi], out)) {
                return;
            }
        }
    }
}

static uintptr_t find_soinfo_by_base(const hb_proc_snap_t *snap, const solist_walk_t *sw,
                                     uintptr_t target_base) noexcept {
    if (!sw->verified || target_base == 0) return 0;
    uintptr_t cur = sw->solist_head;
    for (int steps = 0; cur != 0 && steps < 1024; ++steps) {
        uintptr_t c = hb::arch::strip_data_ptr(cur);
        if (!hb_is_range_readable(snap, c, 256u)) break;
        uint8_t node_buf[256];
        if (hb_safe_copy_from_self(reinterpret_cast<const void *>(cur), node_buf, sizeof(node_buf)) != 0) break;
        hb::CheckedSpan nspan(node_buf, sizeof(node_buf));
        uintptr_t bval = 0, nxt = 0;
        if (!nspan.read(sw->base_off, &bval) || !nspan.read(sw->next_off, &nxt)) break;
        if (bval == target_base) return c;
        if (nxt == cur) break;
        cur = nxt;
    }
    return 0;
}

struct find_lib_base_t {
    const char *needle;
    uintptr_t found_base;
};

static int find_lib_base_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    auto *fl = static_cast<find_lib_base_t *>(data);
    if (info->dlpi_name && strstr(info->dlpi_name, fl->needle) != nullptr) {
        fl->found_base = static_cast<uintptr_t>(info->dlpi_addr);
        return 1;
    }
    return 0;
}

/* ============================================================================
 * [D1 + D2 + B9 + B13] SELinux, Mountinfo, EROFS/Rename, RO Scope, Cgroup Helpers
 * ============================================================================ */
static int read_selinux_int(const char *path, int fallback) noexcept {
    ScopedMallocStr buf;
    if (hb_raw_read_file(path, buf.addr(), nullptr, nullptr) != 0 || !buf) return fallback;
    int v = atoi(buf.get());
    return (v > 0) ? v : fallback;
}

static uint32_t read_selinux_perm_bit(const char *cls_name, const char *perm_name) noexcept {
    char p[160];
    snprintf(p, sizeof(p), "/sys/fs/selinux/class/%s/perms/%s", cls_name, perm_name);
    int idx = read_selinux_int(p, 0);
    if (idx <= 0 || idx > 32) return 0u;
    return 1u << (idx - 1);
}

static void probe_selinux_context_exists(const char *ctx_str, int *out_rc, int *out_err) noexcept {
    *out_rc = -1;
    *out_err = 0;
    long fd_raw = hb::sys::openat(AT_FDCWD, "/sys/fs/selinux/context", O_RDWR | O_CLOEXEC, 0);
    if (fd_raw < 0) {
        *out_err = static_cast<int>(-fd_raw);
        return;
    }
    hb::ScopedFd fd(static_cast<int>(fd_raw));
    long w = hb::sys::write(fd.get(), ctx_str, strlen(ctx_str));
    if (w < 0) {
        *out_rc = -1;
        *out_err = static_cast<int>(-w);
    } else {
        *out_rc = static_cast<int>(w);
    }
}

static int probe_selinux_write_ep_once(const char *ep_path, const char *payload, int *out_err) noexcept {
    if (out_err) *out_err = 0;
    long fd_raw = hb::sys::openat(AT_FDCWD, ep_path, O_RDWR | O_CLOEXEC, 0);
    if (fd_raw < 0) {
        if (out_err) *out_err = static_cast<int>(-fd_raw);
        return -1;
    }
    hb::ScopedFd fd(static_cast<int>(fd_raw));
    long w = hb::sys::write(fd.get(), payload, strlen(payload));
    if (w < 0) {
        if (out_err) *out_err = static_cast<int>(-w);
        return -1;
    }
    return static_cast<int>(w);
}

static void probe_selinux_access_av(
    const char *sctx, const char *tctx, int tclass,
    int *out_rc, int *out_err, uint32_t *out_allowed, uint32_t *out_flags, uint32_t *out_seqno
) noexcept {
    *out_rc = -1;
    *out_err = 0;
    *out_allowed = 0;
    *out_flags = 0;
    if (out_seqno) *out_seqno = 0;
    if (tclass <= 0) {
        *out_err = EINVAL;
        return;
    }

    long fd_raw = hb::sys::openat(AT_FDCWD, "/sys/fs/selinux/access", O_RDWR | O_CLOEXEC, 0);
    if (fd_raw < 0) {
        *out_err = static_cast<int>(-fd_raw);
        return;
    }
    hb::ScopedFd fd(static_cast<int>(fd_raw));
    char req[256];
    int rlen = snprintf(req, sizeof(req), "%s %s %d", sctx, tctx, tclass);
    if (rlen < 0) rlen = 0;
    if (static_cast<size_t>(rlen) >= sizeof(req)) rlen = static_cast<int>(sizeof(req) - 1u);

    long w = hb::sys::write(fd.get(), req, static_cast<size_t>(rlen));
    if (w < 0) {
        *out_rc = -1;
        *out_err = static_cast<int>(-w);
    } else {
        *out_rc = static_cast<int>(w);
        char resp[128] = "";
        long r = hb::sys::read(fd.get(), resp, sizeof(resp) - 1u);
        if (r > 0) {
            resp[r] = '\0';
            unsigned int allowed = 0, decided = 0, aa = 0, ad = 0, seq = 0, fl = 0;
            int n = sscanf(resp, "%x %x %x %x %u %x", &allowed, &decided, &aa, &ad, &seq, &fl);
            if (n >= 1) *out_allowed = allowed;
            if (n >= 5 && out_seqno) *out_seqno = seq;
            if (n >= 6) *out_flags = fl;
        }
    }
}

static bool mountinfo_has_mountpoint(const char *mibuf, const char *target_mp,
                                     bool require_tmpfs = false) noexcept {
    if (!mibuf || !target_mp) return false;
    size_t tlen = strlen(target_mp);
    const char *p = mibuf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? static_cast<size_t>(nl - p) : strlen(p);
        char tmp[512];
        if (len >= sizeof(tmp)) len = sizeof(tmp) - 1u;
        memcpy(tmp, p, len);
        tmp[len] = '\0';
        int mid = 0, pid = 0;
        unsigned maj = 0, min = 0;
        char root[96] = "", mp[192] = "", opts[96] = "";
        if (sscanf(tmp, "%d %d %u:%u %95s %191s %95s", &mid, &pid, &maj, &min, root, mp, opts) == 7) {
            if (strlen(mp) == tlen && strcmp(mp, target_mp) == 0) {
                if (!require_tmpfs) return true;
                const char *sep = strstr(tmp, " - ");
                char fs[40] = "";
                if (sep && sscanf(sep + 3, "%39s", fs) == 1 && strcmp(fs, "tmpfs") == 0) {
                    return true;
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return false;
}

static int probe_light_erofs_and_rename(const char *mibuf, int *out_erofs_anom, int *out_rename_anom) noexcept {
    int erofs_anom = 0, rename_anom = 0;

    /* AUD-01: Gate raw statx & renameat2 strictly on runtime Seccomp probes (not spoofable API prop)
     * and sync EROFS statx check with hb_snapshot.cpp P0-4 (fs-verity 0x100014 & Linux <5.3 safe). */
    const bool statx_ok = az_supports_statx();
    const bool renameat2_ok = az_supports_renameat2();

    if (statx_ok) {
        struct utsname uts;
        int kmaj = 0, kmin = 0;
        if (uname(&uts) == 0) {
            (void)sscanf(uts.release, "%d.%d", &kmaj, &kmin);
        }
        const bool legacy_erofs = (kmaj > 0 && (kmaj < 5 || (kmaj == 5 && kmin < 3)));
        constexpr uint64_t kErofsReqMask = HB_STATX_ATTR_COMPRESSED | HB_STATX_ATTR_IMMUTABLE; /* 0x14 */
        constexpr uint64_t kErofsForbidMask = 0x000008E0ULL; /* ENCRYPTED | APPEND | NODUMP | NOATIME */

        static const char *const k_dirs[] = { "/vendor/etc/display", "/system/etc" };
        for (size_t i = 0; i < 2; ++i) {
            if (mountinfo_has_mountpoint(mibuf, k_dirs[i])) continue;
            struct statfs sfs;
            if (statfs(k_dirs[i], &sfs) != 0 || static_cast<unsigned long>(sfs.f_type) != EROFS_SUPER_MAGIC_V1) {
                continue;
            }
            hb::ScopedFd dfd(static_cast<int>(hb::sys::openat(AT_FDCWD, k_dirs[i],
                                                              O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0)));
            if (!dfd) continue;

            uint8_t dbuf[4096];
            long nr = hb::sys::getdents64(dfd.get(), dbuf, sizeof(dbuf));
            if (nr <= 0) continue;

            hb::CheckedSpan dspan(dbuf, static_cast<size_t>(nr));
            int checked = 0;
            for (size_t pos = 0; pos < dspan.size() && checked < 48; ) {
                decoded_dirent64_t de;
                size_t next_pos = 0;
                if (!decode_dirent64(dspan, pos, &de, &next_pos)) break;
                pos = next_pos;
                if (de.d_name[0] == '.') continue;
                hb_statx_t stx;
                if (hb_raw_statx(dfd.get(), de.d_name, AT_SYMLINK_NOFOLLOW,
                                 HB_STATX_BASIC_STATS | HB_STATX_BTIME, &stx) == 0 && S_ISREG(stx.stx_mode)) {
                    checked++;
                    bool attr_bad = false;
                    bool no_immut = false;
                    if (!legacy_erofs) {
                        attr_bad = (((stx.stx_attributes_mask & kErofsReqMask) != kErofsReqMask) ||
                                    ((stx.stx_attributes_mask & kErofsForbidMask) != 0ULL));
                        no_immut = ((stx.stx_attributes & HB_STATX_ATTR_IMMUTABLE) == 0ULL);
                    }
                    bool has_btime = ((stx.stx_mask & HB_STATX_BTIME) != 0U);
                    bool has_enc = ((stx.stx_attributes & HB_STATX_ATTR_ENCRYPTED) != 0ULL);
                    if (attr_bad || no_immut || has_btime || has_enc) {
                        erofs_anom++;
                    }
                }
            }
        }
    }

    /* J4: Lightweight C4 renameat2 across 4 RO parent->child pairs (runtime Seccomp gated) */
    if (renameat2_ok) {
        static const char *const k_pairs[4][2] = {
            { "/system", "/system/etc" },
            { "/system", "/system/bin" },
            { "/vendor", "/vendor/etc" },
            { "/product", "/product/etc" }
        };
        for (size_t i = 0; i < 4; ++i) {
            if (mountinfo_has_mountpoint(mibuf, k_pairs[i][1])) continue;
            hb::ScopedFd pfd(static_cast<int>(hb::sys::openat(AT_FDCWD, k_pairs[i][0],
                                                              O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0)));
            hb::ScopedFd cfd(static_cast<int>(hb::sys::openat(AT_FDCWD, k_pairs[i][1],
                                                              O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0)));
            if (pfd && cfd) {
                long r = hb::sys::renameat2(pfd.get(), "_hb_no_p", cfd.get(), "_hb_no_c", 0);
                if (r == -EXDEV) rename_anom++;
            }
        }
    }

    if (out_erofs_anom) *out_erofs_anom = erofs_anom;
    if (out_rename_anom) *out_rename_anom = rename_anom;
    return 0;
}

/* ============================================================================
 * [KSM-T6] Shared RO Scope Fingerprint (Dynamic SafeJsonWriter + OOM-Safe D2)
 * ============================================================================ */
static int hb_cmp_cstr_ptr(const void *a, const void *b) noexcept {
    const char *sa = *static_cast<const char *const *>(a);
    const char *sb = *static_cast<const char *const *>(b);
    return strcmp(sa, sb);
}

static uint64_t hb_fnv1a_64_bytes(uint64_t h, const uint8_t *data, size_t n) noexcept {
    for (size_t i = 0; i < n; ++i) {
        h ^= static_cast<uint64_t>(data[i]);
        h *= 0x100000001b3ULL;
    }
    return h;
}

static void hb_write_ro_scope_fp_json(const char *mibuf, hb::SafeJsonWriter &jw) noexcept {
    static const char *const k_dirs[] = {
        "/system/etc", "/system/etc/security/cacerts", "/system/fonts", "/vendor/etc", "/product/etc",
        "/system_ext/app", "/product/app"
    };
    static const char *const k_files[] = {
        "/system/etc/hosts",
#if HB_ARCH_IS_64BIT
        "/system/bin/app_process64", "/system/lib64/libc.so", "/system/lib64/libart.so",
#else
        "/system/bin/app_process32", "/system/lib/libc.so", "/system/lib/libart.so",
#endif
        "/system/fonts/Roboto-Regular.ttf",
        "/vendor/build.prop", "/system/build.prop", "/system/etc/selinux/plat_property_contexts",
        "/system_ext/app/SoterService/SoterService.apk",
        "/product/app/SoterService/SoterService.apk"
    };

    const bool use_statx = az_supports_statx();

    jw.begin_obj();
    jw.key("dirs", false);
    jw.begin_arr();

    for (size_t i = 0; i < sizeof(k_dirs) / sizeof(k_dirs[0]); ++i) {
        const char *d = k_dirs[i];
        int acc = 0, cnt = 0, trunc = 0;
        uint64_t nhash = 0;

        if (mountinfo_has_mountpoint(mibuf, d)) {
            acc = 0;
        } else {
            long dfd_raw = hb::sys::openat(AT_FDCWD, d, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
            if (dfd_raw < 0) {
                acc = (dfd_raw == -ENOENT) ? -1 : 0;
            } else {
                hb::ScopedFd dfd(static_cast<int>(dfd_raw));
                acc = 1;
                ScopedStrList names;
                bool oom_abort = false;
                uint8_t dbuf[8192];

                for (;;) {
                    long nr = hb::sys::getdents64(dfd.get(), dbuf, sizeof(dbuf));
                    if (nr <= 0) break;
                    hb::CheckedSpan dspan(dbuf, static_cast<size_t>(nr));
                    for (size_t pos = 0; pos < dspan.size(); ) {
                        decoded_dirent64_t de;
                        size_t next_pos = 0;
                        if (!decode_dirent64(dspan, pos, &de, &next_pos)) break;
                        pos = next_pos;
                        if (de.d_name[0] == '.' &&
                            (de.d_name[1] == '\0' || (de.d_name[1] == '.' && de.d_name[2] == '\0'))) {
                            continue;
                        }
                        if (names.items.size() < 1024u) {
                            char *dup = strdup(de.d_name);
                            if (!dup) {
                                /* D2 OOM safety: abort this dir's hash so no partial-hash false diff occurs! */
                                trunc = 1;
                                oom_abort = true;
                                break;
                            }
                            if (!names.items.push_back(dup)) {
                                free(dup);
                                trunc = 1;
                                oom_abort = true;
                                break;
                            }
                        } else {
                            trunc = 1;
                        }
                    }
                    if (oom_abort) break;
                }

                if (oom_abort) {
                    names.clear();
                    cnt = 0;
                    nhash = 0;
                } else if (!names.items.empty()) {
                    cnt = static_cast<int>(names.items.size());
                    qsort(names.items.data(), names.items.size(), sizeof(char *), hb_cmp_cstr_ptr);
                    uint64_t h = 0xcbf29ce484222325ULL;
                    for (size_t k = 0; k < names.items.size(); ++k) {
                        const char *s = names.items[k];
                        h = hb_fnv1a_64_bytes(h, reinterpret_cast<const uint8_t *>(s), strlen(s) + 1u);
                    }
                    nhash = h;
                }
            }
        }

        if (i > 0) jw.comma();
        char hbuf[24];
        snprintf(hbuf, sizeof(hbuf), "%016llx", static_cast<unsigned long long>(nhash));
        jw.begin_obj();
        jw.kv_str("p", d, false);
        jw.kv_i64("acc", acc, true);
        jw.kv_i64("cnt", cnt, true);
        jw.kv_i64("trunc", trunc, true);
        jw.kv_str("h", hbuf, true);
        jw.end_obj();
    }

    jw.end_arr();
    jw.key("files", true);
    jw.begin_arr();

    for (size_t i = 0; i < sizeof(k_files) / sizeof(k_files[0]); ++i) {
        const char *f = k_files[i];
        int acc = 0, content_ok = 0;
        uint64_t sz = 0, ino = 0, chash = 0;
        int64_t mt = 0;

        bool stat_ok = false;
        int stat_err = 0;
        if (use_statx) {
            hb_statx_t stx;
            long rc = hb_raw_statx(AT_FDCWD, f, AT_SYMLINK_NOFOLLOW, HB_STATX_BASIC_STATS, &stx);
            if (rc == 0) {
                stat_ok = true;
                sz = stx.stx_size;
                ino = stx.stx_ino;
                mt = stx.stx_mtime.tv_sec;
            } else {
                stat_err = static_cast<int>(-rc);
            }
        } else {
            struct stat st;
            if (fstatat(AT_FDCWD, f, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                stat_ok = true;
                sz = static_cast<uint64_t>(st.st_size);
                ino = static_cast<uint64_t>(st.st_ino);
                mt = static_cast<int64_t>(st.st_mtim.tv_sec);
            } else {
                stat_err = errno;
            }
        }

        if (!stat_ok) {
            acc = (stat_err == ENOENT) ? -1 : 0;
        } else {
            acc = 1;
            hb::ScopedFd fd(static_cast<int>(hb::sys::openat(AT_FDCWD, f,
                                                             O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0)));
            if (fd) {
                uint8_t buf[4096];
                long nr = hb::sys::pread64(fd.get(), buf, sizeof(buf), 0);
                if (nr > 0) {
                    content_ok = 1;
                    chash = hb_fnv1a_64_bytes(0xcbf29ce484222325ULL, buf, static_cast<size_t>(nr));
                }
            }
        }

        if (i > 0) jw.comma();
        char chbuf[24];
        snprintf(chbuf, sizeof(chbuf), "%016llx", static_cast<unsigned long long>(chash));
        jw.begin_obj();
        jw.kv_str("p", f, false);
        jw.kv_i64("acc", acc, true);
        jw.kv_u64("sz", sz, true);
        jw.kv_u64("ino", ino, true);
        jw.kv_i64("mt", mt, true);
        jw.kv_i64("cok", content_ok, true);
        jw.kv_str("ch", chbuf, true);
        jw.end_obj();
    }

    jw.end_arr();
    jw.end_obj();
}

/* ============================================================================
 * [TSY-T2] AppZygote Cgroup v2 Live Process vs getpriority(-ESRCH)
 * ============================================================================ */
static int read_cgroup_populated(const char *ev_path, int *out_err) noexcept {
    if (out_err) *out_err = 0;
    long fd_raw = hb::sys::openat(AT_FDCWD, ev_path, O_RDONLY | O_CLOEXEC, 0);
    if (fd_raw < 0) {
        if (out_err) *out_err = static_cast<int>(-fd_raw);
        return -1;
    }
    hb::ScopedFd fd(static_cast<int>(fd_raw));
    char buf[128];
    long nr = hb::sys::read(fd.get(), buf, sizeof(buf) - 1u);
    if (nr <= 0) {
        if (out_err) *out_err = (nr < 0) ? static_cast<int>(-nr) : EIO;
        return -1;
    }
    buf[nr] = '\0';
    return (strstr(buf, "populated 1") != nullptr) ? 1 : 0;
}

static void probe_az_cgroup_prio_split(
    int my_uid,
    int *out_avail,
    char *out_base, size_t base_cap,
    int *out_self_err,
    int *out_active_other,
    int *out_prio_visible_other,
    int *out_split_hits,
    char *out_split_list, size_t list_cap
) noexcept {
    *out_avail = 0;
    *out_self_err = 0;
    *out_active_other = 0;
    *out_prio_visible_other = 0;
    *out_split_hits = 0;
    out_base[0] = '\0';
    out_split_list[0] = '\0';

    static const char *const k_bases[] = { "/sys/fs/cgroup/apps", "/sys/fs/cgroup" };
    const char *base = nullptr;
    int last_err = ENOENT;
    for (size_t i = 0; i < 2; ++i) {
        char self_ev[128];
        snprintf(self_ev, sizeof(self_ev), "%s/uid_%d/cgroup.events", k_bases[i], my_uid);
        int e = 0;
        int pop = read_cgroup_populated(self_ev, &e);
        if (pop == 1) {
            base = k_bases[i];
            *out_self_err = 0;
            break;
        }
        if (e != 0) {
            if (last_err != EACCES) last_err = e;
            if (!out_base[0] && e == EACCES) {
                snprintf(out_base, base_cap, "%s", k_bases[i]);
            }
        }
    }
    if (!base) {
        *out_self_err = last_err;
        return;
    }

    *out_avail = 1;
    snprintf(out_base, base_cap, "%s", base);
    long user_id = static_cast<long>(my_uid) / 100000L;
    long u_start = user_id * 100000L + 10000L;
    long u_end   = u_start + 999L;
    size_t ll = 0;
    const uint64_t cg_start_us = hb_monotonic_us();
    int recheck_sleeps = 0;

    for (long u = u_start; u <= u_end; ++u) {
        if ((u & 31L) == 0 && (hb_monotonic_us() - cg_start_us) > 400000ULL) break;
        if (u == static_cast<long>(my_uid)) continue;
        char evp[128];
        snprintf(evp, sizeof(evp), "%s/uid_%ld/cgroup.events", base, u);
        if (read_cgroup_populated(evp, nullptr) != 1) continue;
        (*out_active_other)++;

        long gp1 = hb::sys::getpriority(PRIO_USER, static_cast<int>(u));
        if (gp1 >= 0) {
            (*out_prio_visible_other)++;
        } else if (gp1 == -ESRCH) {
            if (recheck_sleeps < 24 && (hb_monotonic_us() - cg_start_us) <= 350000ULL) {
                struct timespec ts = { 0, 5000000L };
                nanosleep(&ts, nullptr);
                recheck_sleeps++;
            }
            long gp2 = hb::sys::getpriority(PRIO_USER, static_cast<int>(u));
            if (gp2 == -ESRCH && read_cgroup_populated(evp, nullptr) == 1) {
                (*out_split_hits)++;
                if (*out_split_hits <= 8) {
                    ll = hb_sb_appendf(out_split_list, list_cap, ll, "%s%ld(pop=1)",
                                       *out_split_hits > 1 ? "," : "", u);
                }
            } else if (gp2 >= 0) {
                (*out_prio_visible_other)++;
            }
        }
    }
}

/* ============================================================================
 * [TSY-T1 / B13] Isolated-Process /data/misc/profiles/{cur,ref} <-> /data/user{,_de}
 * P0-6 appDataIsolation FP Fix:
 *   1. Check tmpfs on /data/user, /data/user_de, /data/misc/profiles/cur AND
 *      per-user /data/user/<uid>, /data/user_de/<uid>, /data/misc/profiles/cur/<uid>!
 *   2. Require anchor_ok to be satisfied by at least one NON-SELF system package
 *      anchor (NEVER self_pkg alone, which is bind-mounted even under appDataIsolation!).
 * ============================================================================ */
static void probe_iso_tosya_profile_split(
    int iso_uid,
    const char *mibuf,
    int *out_avail,
    int *out_cur_tmpfs,
    int *out_checked,
    int *out_profile_present,
    int *out_split_hits,
    int *out_prio_hidden,
    char *out_hits, size_t hits_cap
) noexcept {
    *out_avail = 0;
    *out_cur_tmpfs = 0;
    *out_checked = 0;
    *out_profile_present = 0;
    *out_split_hits = 0;
    *out_prio_hidden = 0;
    out_hits[0] = '\0';

    long user_id = static_cast<long>(iso_uid) / 100000L;
    char mp_user_id[96], mp_user_de_id[96], mp_cur_id[112];
    snprintf(mp_user_id, sizeof(mp_user_id), "/data/user/%ld", user_id);
    snprintf(mp_user_de_id, sizeof(mp_user_de_id), "/data/user_de/%ld", user_id);
    snprintf(mp_cur_id, sizeof(mp_cur_id), "/data/misc/profiles/cur/%ld", user_id);

    if (mountinfo_has_mountpoint(mibuf, "/data/misc/profiles/cur", false) ||
        mountinfo_has_mountpoint(mibuf, "/data/user", false) ||
        mountinfo_has_mountpoint(mibuf, "/data/user_de", true) ||
        mountinfo_has_mountpoint(mibuf, mp_user_id, true) ||
        mountinfo_has_mountpoint(mibuf, mp_user_de_id, true) ||
        mountinfo_has_mountpoint(mibuf, mp_cur_id, true)) {
        *out_cur_tmpfs = 1;
        return;
    }

    uid_t app_lo = static_cast<uid_t>(user_id * 100000L + 10000L);
    uid_t app_hi = static_cast<uid_t>(user_id * 100000L + 20000L);

    char self_pkg[128] = "com.scdetector.app";
    ScopedMallocStr cmdbuf;
    size_t cmdlen = 0;
    if (hb_raw_read_file("/proc/self/cmdline", cmdbuf.addr(), &cmdlen, nullptr) == 0 &&
        cmdbuf && cmdbuf.get()[0]) {
        char *colon = strchr(cmdbuf.get(), ':');
        if (colon) *colon = '\0';
        if (strchr(cmdbuf.get(), '.') != nullptr) {
            snprintf(self_pkg, sizeof(self_pkg), "%s", cmdbuf.get());
        }
    }

    /* P0-6: ONLY non-self system package anchors may satisfy anchor_ok (NEVER self_pkg!) */
    static const char *const k_sys_anchors[] = {
        "com.android.providers.media.module",
        "com.google.android.providers.media.module",
        "com.android.systemui",
        "com.android.settings",
        "com.android.shell"
    };
    bool anchor_ok = false;
    for (size_t i = 0; i < sizeof(k_sys_anchors) / sizeof(k_sys_anchors[0]); ++i) {
        const char *ap = k_sys_anchors[i];
        if (strcmp(ap, self_pkg) == 0) continue;
        char ac[200], ar[200], au[200], ad[200];
        snprintf(ac, sizeof(ac), "/data/misc/profiles/cur/%ld/%s", user_id, ap);
        snprintf(ar, sizeof(ar), "/data/misc/profiles/ref/%s", ap);
        snprintf(au, sizeof(au), "/data/user/%ld/%s", user_id, ap);
        snprintf(ad, sizeof(ad), "/data/user_de/%ld/%s", user_id, ap);
        struct stat stc, str;
        if (lstat(ac, &stc) == 0 && S_ISDIR(stc.st_mode) &&
            lstat(ar, &str) == 0 && S_ISDIR(str.st_mode) &&
            hb::sys::faccessat(AT_FDCWD, au, F_OK) == 0 &&
            hb::sys::faccessat(AT_FDCWD, ad, F_OK) == 0) {
            anchor_ok = true;
            break;
        }
    }

    char negp[200];
    snprintf(negp, sizeof(negp), "/data/misc/profiles/cur/%ld/com._hb_no_pkg_98765", user_id);
    struct stat st_neg;
    bool neg_ok = (lstat(negp, &st_neg) < 0 && errno == ENOENT);
    if (!anchor_ok || !neg_ok) return;

    *out_avail = 1;

    static const char *const k_pkgs[] = {
        /* Blacklist-mode targets */
        "org.frknkrc44.hma_oss", "com.tsng.hidemyapplist", "com.tsng.hidemyapplist.debug",
        "com.sukisu.nova", "com.sukisu.ultra", "com.rifsxd.ksunext", "me.weishu.kernelsu",
        "me.bmax.apatch", "com.topjohnwu.magisk", "io.github.huskydg.magisk", "io.github.vvb2060.magisk",
        "org.lsposed.manager", "io.github.lsposed.manager",
        "com.omarea.vtools", "bin.mt.plus", "bin.mt.plus.canary", "flar2.devcheck",
        "io.github.qwq233.keyattestation", "io.github.vvb2060.keyattestation", "io.github.vvb2060.mahoshojo",
        "com.reveny.nativecheck", "icu.nullptr.nativetest", "io.github.a13e300.fusefixer",
        "com.cooler.control", "com.op.lspdoze", "cn.myflv.noactive",
        "com.termux", "moe.shizuku.privileged.api", "com.chelpus.lackypatch",
        /* Whitelist-mode anchors */
        "com.android.chrome", "com.google.android.gms", "com.android.vending",
        "com.android.settings", "com.android.phone", "com.android.contacts",
        "com.android.deskclock", "com.android.calendar", "com.android.camera",
        "com.android.camera2", "com.android.gallery3d", "com.android.mms",
        "com.android.documentsui", "com.android.nfc", "com.android.bluetooth",
        "com.google.android.gsf", "com.google.android.youtube", "com.google.android.apps.photos",
        "com.tencent.mm", "com.eg.android.AlipayGphone", "com.taobao.taobao",
        "com.coloros.filemanager", "com.coloros.gallery3d", "com.miui.gallery",
        "com.miui.home", "com.sec.android.app.launcher"
    };

    size_t hl = 0;
    for (size_t i = 0; i < sizeof(k_pkgs) / sizeof(k_pkgs[0]); ++i) {
        const char *pkg = k_pkgs[i];
        if (strcmp(pkg, self_pkg) == 0) continue;
        (*out_checked)++;

        char pc[200], pr[200], pu[200], pd[200];
        snprintf(pc, sizeof(pc), "/data/misc/profiles/cur/%ld/%s", user_id, pkg);
        snprintf(pr, sizeof(pr), "/data/misc/profiles/ref/%s", pkg);
        struct stat stc, str;
        if (lstat(pc, &stc) != 0 || !S_ISDIR(stc.st_mode)) continue;
        if (stc.st_uid < app_lo || stc.st_uid >= app_hi) continue;
        if (lstat(pr, &str) != 0 || !S_ISDIR(str.st_mode)) continue;
        (*out_profile_present)++;

        snprintf(pu, sizeof(pu), "/data/user/%ld/%s", user_id, pkg);
        snprintf(pd, sizeof(pd), "/data/user_de/%ld/%s", user_id, pkg);
        long ru = hb::sys::faccessat(AT_FDCWD, pu, F_OK);
        long rd = hb::sys::faccessat(AT_FDCWD, pd, F_OK);
        if (ru == -ENOENT && rd == -ENOENT) {
            (*out_split_hits)++;
            long gp = hb::sys::getpriority(PRIO_USER, static_cast<int>(stc.st_uid));
            if (gp == -ESRCH) (*out_prio_hidden)++;
            if (*out_split_hits <= 8) {
                hl = hb_sb_appendf(out_hits, hits_cap, hl, "%s%s(uid=%u,prio=%ld)",
                                   *out_split_hits > 1 ? ", " : "", pkg,
                                   static_cast<unsigned>(stc.st_uid), gp);
            }
        }
    }
}

struct az_se_status_t {
    uint32_t version;
    uint32_t sequence;
    uint32_t enforcing;
    uint32_t policyload;
    uint32_t deny_unknown;
};

static void write_av_obj(hb::SafeJsonWriter &jw, const char *key_name,
                         int rc, int err, uint32_t allow, uint32_t flags, uint32_t seq) noexcept {
    char hex[20];
    snprintf(hex, sizeof(hex), "0x%x", allow);
    jw.key(key_name, true);
    jw.begin_obj();
    jw.kv_i64("rc", rc, false);
    jw.kv_i64("err", err, true);
    jw.kv_str("allow", hex, true);
    jw.kv_u64("flags", flags, true);
    jw.kv_u64("seq", seq, true);
    jw.end_obj();
}

} // namespace

extern "C" {

char *hb_run_b2_probe_json_alloc(const char *lib_a, const char *lib_b) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t dummy_rep;
    memset(&dummy_rep, 0, sizeof(dummy_rep));
    hb_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.rep = &dummy_rep;

    /* 1. Freeze clean Phase 0a snapshot inside UI-less :probe_b2 BEFORE dlopen! */
    hb_snapshot_init(&ctx);

    int la_vmas_before = 0;
    long la_ro_pd_before = 0;
    bool has_native_bridge = false;
    for (int i = 0; i < ctx.snap.vma_count; ++i) {
        const hb_vma_t *v = &ctx.snap.vmas[i];
        if (strcmp(v->path, "[anon:linker_alloc]") == 0) {
            la_vmas_before++;
            if (v->r && !v->w && !v->x) la_ro_pd_before += v->private_dirty_kb;
        }
        /* P1-10: Detect ARM->x86 NativeBridge translation libs in maps */
        if (strstr(v->path, "libndk_translation.so") != nullptr ||
            strstr(v->path, "libhoudini.so") != nullptr) {
            has_native_bridge = true;
        }
    }

    int pure_anon_exec = 0, native_bridge_exec_skipped = 0, pure_anon_elf = 0;
    char pure_ev[240] = "";
    size_t b2_pg = ctx.snap.page_size ? ctx.snap.page_size : 4096u;

    for (int i = 0; i < ctx.snap.vma_count; ++i) {
        const hb_vma_t *v = &ctx.snap.vmas[i];
        if (v->r && (v->end > v->start) &&
            static_cast<size_t>(v->end - v->start) >= sizeof(ElfW(Ehdr)) &&
            v->start != ctx.snap.auxv.at_sysinfo_ehdr &&
            (v->path[0] == '\0' || (v->x && strncmp(v->path, "/memfd:", 7) == 0))) {
            unsigned char mc = 0;
            ElfW(Ehdr) eh;
            if (hb::sys::mincore(reinterpret_cast<void *>(v->start), b2_pg, &mc) == 0 && (mc & 1u) &&
                hb_safe_copy_from_self(reinterpret_cast<const void *>(v->start), &eh, sizeof(eh)) == 0 &&
                eh.e_ident[0] == 0x7f && eh.e_ident[1] == 'E' &&
                eh.e_ident[2] == 'L' && eh.e_ident[3] == 'F' &&
                eh.e_ident[EI_CLASS] == HB_ARCH_ELF_CLASS &&
                eh.e_machine == HB_ARCH_ELF_MACHINE) {
                pure_anon_elf++;
                if (!pure_ev[0]) {
                    snprintf(pure_ev, sizeof(pure_ev), "UI-less anon %s ELF at 0x%lx",
                             hb::arch::kAbiName, static_cast<unsigned long>(v->start));
                }
            }
        }
        if (!v->x) continue;
        if (strcmp(v->path, "[vdso]") == 0 ||
            strcmp(v->path, "[vsyscall]") == 0 ||
            strcmp(v->path, "[vectors]") == 0 ||
            v->start == ctx.snap.auxv.at_sysinfo_ehdr) continue;
        if (hb_is_verified_art_jit(&ctx.snap, v)) continue;
        bool in_dl = false;
        for (int k = 0; k < ctx.snap.dl_seg_count; ++k) {
            if (v->start >= ctx.snap.dl_segs[k].start && v->start < ctx.snap.dl_segs[k].end) {
                in_dl = true;
                break;
            }
        }
        if (in_dl) continue;
        if (v->path[0] == '/' && strstr(v->path, "(deleted)") == nullptr &&
            strncmp(v->path, "/memfd:", 7) != 0 &&
            (strstr(v->path, ".odex") || strstr(v->path, ".oat") || strstr(v->path, ".vdex") ||
             strstr(v->path, ".apk") || strstr(v->path, "/bin/"))) {
            continue;
        }
        if (has_native_bridge) {
            native_bridge_exec_skipped++;
        } else {
            pure_anon_exec++;
            if (!pure_ev[0]) {
                snprintf(pure_ev, sizeof(pure_ev), "UI-less unregistered exec VMA 0x%lx (%ldkB) %s",
                         static_cast<unsigned long>(v->start), v->size_kb,
                         v->path[0] ? v->path : "<unnamed>");
            }
        }
    }

    /* 2. Collect dl_iterate_phdr baseline BEFORE active dlopen */
    dl_stats_t s0, s1, s2;
    memset(&s0, 0, sizeof(s0));
    memset(&s1, 0, sizeof(s1));
    memset(&s2, 0, sizeof(s2));
    dl_iterate_phdr(b2_dl_stats_cb, &s0);

    uintptr_t solist_sym = 0;
    solist_walk_t sw_before;
    memset(&sw_before, 0, sizeof(sw_before));
    if (s0.linker_path[0]) {
        static const char *const k_solist_syms[] = {
            "__dl__ZL11solist_head", "_ZL11solist_head",
            "__dl__ZL6solist", "_ZL6solist", "solist"
        };
        for (size_t k = 0; k < sizeof(k_solist_syms) / sizeof(k_solist_syms[0]); ++k) {
            if (find_elf_sym_addr(s0.linker_path, s0.linker_base, k_solist_syms[k], &solist_sym) == 0) {
                probe_solist_layout(&ctx.snap, solist_sym, s0.libc_base, &sw_before);
                if (sw_before.verified) break;
            }
        }
    }

    /* 3. Active LIFO provocation: dlopen canary A, then canary B */
    const char *pa = (lib_a && lib_a[0]) ? lib_a : "libhb_dummy_a.so";
    const char *pb = (lib_b && lib_b[0]) ? lib_b : "libhb_dummy_b.so";
    void *ha = dlopen(pa, RTLD_NOW | RTLD_LOCAL);
    dl_iterate_phdr(b2_dl_stats_cb, &s1);
    void *hb = dlopen(pb, RTLD_NOW | RTLD_LOCAL);
    dl_iterate_phdr(b2_dl_stats_cb, &s2);

    /* Re-read maps so new soinfo pointers are readable in hb_find_vma */
    hb_snapshot_free(&ctx.snap);
    hb_snapshot_init(&ctx);

    uintptr_t base_a = 0, base_b = 0, si_a = 0, si_b = 0;
    if (ha) {
        find_lib_base_t fa{ "hb_dummy_a", 0 };
        dl_iterate_phdr(find_lib_base_cb, &fa);
        base_a = fa.found_base;
        if (sw_before.verified) si_a = find_soinfo_by_base(&ctx.snap, &sw_before, base_a);
    }
    if (hb) {
        find_lib_base_t fb{ "hb_dummy_b", 0 };
        dl_iterate_phdr(find_lib_base_cb, &fb);
        base_b = fb.found_base;
        if (sw_before.verified) si_b = find_soinfo_by_base(&ctx.snap, &sw_before, base_b);
    }

    int counter_mismatch = 0;
    if (s0.adds >= s0.subs) {
        unsigned long long expected = s0.adds - s0.subs;
        if (static_cast<unsigned long long>(s0.count) > expected + 2ULL ||
            expected > static_cast<unsigned long long>(s0.count) + 4ULL) {
            counter_mismatch = 1;
        }
    }

    int lifo_hole_hit = 0;
    long long delta_ab = 0;
    if (sw_before.verified && si_a != 0 && si_b != 0) {
        delta_ab = static_cast<long long>(si_b) - static_cast<long long>(si_a);
        long long abs_d = delta_ab >= 0 ? delta_ab : -delta_ab;
        const hb_vma_t *va = hb_find_vma(&ctx.snap, si_a, 0);
        const hb_vma_t *vb = hb_find_vma(&ctx.snap, si_b, 0);
        if (va != nullptr && va == vb &&
            si_a > sw_before.min_node && si_a + ctx.snap.page_size < sw_before.max_node &&
            abs_d > static_cast<long long>(ctx.snap.page_size)) {
            lifo_hole_hit = 1;
        }
    }

    int pid = static_cast<int>(getpid());
    int uid = static_cast<int>(getuid());
    uint64_t dur = hb_monotonic_us() - t0;

    char hex_min[24], hex_max[24], hex_sia[24], hex_sib[24];
    snprintf(hex_min, sizeof(hex_min), "0x%lx", static_cast<unsigned long>(sw_before.min_node));
    snprintf(hex_max, sizeof(hex_max), "0x%lx", static_cast<unsigned long>(sw_before.max_node));
    snprintf(hex_sia, sizeof(hex_sia), "0x%lx", static_cast<unsigned long>(si_a));
    snprintf(hex_sib, sizeof(hex_sib), "0x%lx", static_cast<unsigned long>(si_b));

    hb::SafeJsonWriter jw(1024);
    jw.begin_obj();
    jw.kv_i64("pid", pid, false);
    jw.kv_i64("uid", uid, true);
    jw.kv_u64("durationUs", dur, true);
    jw.kv_bool("hasGpuOrWebview", ctx.snap.has_gpu_or_webview != 0, true);
    jw.kv_bool("hasNativeBridge", has_native_bridge, true);
    jw.kv_i64("nativeBridgeExecSkipped", native_bridge_exec_skipped, true);
    jw.kv_i64("dlCount0", s0.count, true);
    jw.kv_u64("adds0", s0.adds, true);
    jw.kv_u64("subs0", s0.subs, true);
    jw.kv_i64("dlCount1", s1.count, true);
    jw.kv_u64("adds1", s1.adds, true);
    jw.kv_u64("subs1", s1.subs, true);
    jw.kv_i64("dlCount2", s2.count, true);
    jw.kv_u64("adds2", s2.adds, true);
    jw.kv_u64("subs2", s2.subs, true);
    jw.kv_bool("haOk", ha != nullptr, true);
    jw.kv_bool("hbOk", hb != nullptr, true);
    jw.kv_bool("solistVerified", sw_before.verified != 0, true);
    jw.kv_i64("solistNodes0", sw_before.node_count, true);
    jw.kv_str("minNode0", hex_min, true);
    jw.kv_str("maxNode0", hex_max, true);
    jw.kv_str("siA", hex_sia, true);
    jw.kv_str("siB", hex_sib, true);
    jw.kv_i64("deltaAB", delta_ab, true);
    jw.kv_i64("laVmasBefore", la_vmas_before, true);
    jw.kv_i64("laRoDirtyBeforeKb", la_ro_pd_before, true);
    jw.kv_i64("counterMismatch", counter_mismatch, true);
    jw.kv_i64("lifoHoleHit", lifo_hole_hit, true);
    jw.kv_i64("pureAnonElf", pure_anon_elf, true);
    jw.kv_i64("pureAnonExec", pure_anon_exec, true);
    jw.kv_str("pureEv", pure_ev, true);
    jw.end_obj();

    hb_snapshot_free(&ctx.snap);
    return jw.release_c_str();
}

char *hb_run_main_ro_scope_fp_json_alloc(void) {
    ScopedMallocStr mibuf;
    (void)hb_raw_read_file("/proc/self/mountinfo", mibuf.addr(), nullptr, nullptr);
    hb::SafeJsonWriter jw(4096);
    hb_write_ro_scope_fp_json(mibuf.get(), jw);
    return jw.release_c_str();
}

char *hb_run_appzygote_probe_json_alloc(void) {
    uint64_t t0 = hb_monotonic_us();
    long pg_l = sysconf(_SC_PAGESIZE);
    size_t pg = (pg_l > 0) ? static_cast<size_t>(pg_l) : 4096u;

    int pid = static_cast<int>(getpid());
    int uid = static_cast<int>(getuid());
    char se_ctx[128] = "";
    {
        ScopedMallocStr cbuf;
        size_t clen = 0;
        if (hb_raw_read_file("/proc/self/attr/current", cbuf.addr(), &clen, nullptr) == 0 && cbuf) {
            char *s = cbuf.get();
            while (clen > 0 && (s[clen - 1] == '\n' || s[clen - 1] == '\0')) s[--clen] = '\0';
            snprintf(se_ctx, sizeof(se_ctx), "%s", s);
        }
    }

    /* 0. Dynamic SELinux class/perm resolution */
    int cls_proc  = read_selinux_int("/sys/fs/selinux/class/process/index", 2);
    int cls_proc2 = read_selinux_int("/sys/fs/selinux/class/process2/index", 0);
    int cls_cap   = read_selinux_int("/sys/fs/selinux/class/capability/index", 0);
    int cls_file  = read_selinux_int("/sys/fs/selinux/class/file/index", 0);

    uint32_t bit_execmem   = read_selinux_perm_bit("process", "execmem");
    uint32_t bit_chroot    = read_selinux_perm_bit("capability", "sys_chroot");
    uint32_t bit_file_open = read_selinux_perm_bit("file", "open");
    uint32_t bit_file_read = read_selinux_perm_bit("file", "read");
    uint32_t bit_file_exec = read_selinux_perm_bit("file", "execute");
    uint32_t bit_nosuid    = read_selinux_perm_bit("process2", "nosuid_transition");

    /* 1a. /sys/fs/selinux/context existence oracle */
    int ctx_pos_rc = -1, ctx_pos_err = 0;
    int ctx_neg_rc = -1, ctx_neg_err = 0;
    int ctx_unshare_rc = -1, ctx_unshare_err = 0;
    int ctx_lspfile_rc = -1, ctx_lspfile_err = 0;
    int ctx_ksu_rc = -1, ctx_ksu_err = 0;
    int ctx_ksufile_rc = -1, ctx_ksufile_err = 0;
    int ctx_adbroot_rc = -1, ctx_adbroot_err = 0;
    int ctx_mag_rc = -1, ctx_mag_err = 0;
    int ctx_magfile_rc = -1, ctx_magfile_err = 0;

    probe_selinux_context_exists("u:r:untrusted_app:s0", &ctx_pos_rc, &ctx_pos_err);
    probe_selinux_context_exists("u:r:_hb_no_type:s0", &ctx_neg_rc, &ctx_neg_err);
    probe_selinux_context_exists("u:object_r:unshare_lock_file:s0", &ctx_unshare_rc, &ctx_unshare_err);
    probe_selinux_context_exists("u:object_r:lsposed_file:s0", &ctx_lspfile_rc, &ctx_lspfile_err);
    probe_selinux_context_exists("u:r:ksu:s0", &ctx_ksu_rc, &ctx_ksu_err);
    probe_selinux_context_exists("u:object_r:ksu_file:s0", &ctx_ksufile_rc, &ctx_ksufile_err);
    probe_selinux_context_exists("u:r:adbroot:s0", &ctx_adbroot_rc, &ctx_adbroot_err);
    probe_selinux_context_exists("u:r:magisk:s0", &ctx_mag_rc, &ctx_mag_err);
    probe_selinux_context_exists("u:object_r:magisk_file:s0", &ctx_magfile_rc, &ctx_magfile_err);

    /* 1b. DirtySepolicy / compute_av bitmask + avd.seqno oracle */
    int acc_su_rc = -1, acc_su_err = 0;
    uint32_t acc_su_allow = 0, acc_su_flags = 0, acc_su_seq = 0;
    probe_selinux_access_av("u:r:su:s0", "u:r:init:s0", cls_proc,
                            &acc_su_rc, &acc_su_err, &acc_su_allow, &acc_su_flags, &acc_su_seq);

    int acc_ksu_rc = -1, acc_ksu_err = 0;
    uint32_t acc_ksu_allow = 0, acc_ksu_flags = 0, acc_ksu_seq = 0;
    probe_selinux_access_av("u:r:ksu:s0", "u:r:init:s0", cls_proc,
                            &acc_ksu_rc, &acc_ksu_err, &acc_ksu_allow, &acc_ksu_flags, &acc_ksu_seq);

    int acc_mag_rc = -1, acc_mag_err = 0;
    uint32_t acc_mag_allow = 0, acc_mag_flags = 0, acc_mag_seq = 0;
    probe_selinux_access_av("u:r:magisk:s0", "u:r:init:s0", cls_proc,
                            &acc_mag_rc, &acc_mag_err, &acc_mag_allow, &acc_mag_flags, &acc_mag_seq);

    int acc_base_rc = -1, acc_base_err = 0;
    uint32_t acc_base_allow = 0, acc_base_flags = 0, acc_base_seq = 0;
    probe_selinux_access_av("u:r:untrusted_app:s0", "u:r:init:s0", cls_proc,
                            &acc_base_rc, &acc_base_err, &acc_base_allow, &acc_base_flags, &acc_base_seq);

    /* 1c. ZN-1 & LSP-B2 AOSP CTS neverallow violation edges */
    int edge_rc = -1, edge_err = 0;
    uint32_t edge_allow = 0, edge_fl = 0, edge_seq = 0;
    int ss_execmem = 0, zyg_execmem = 0, zyg_chroot = 0, zyg_nsfs_or = 0;
    int ss_apk_exec = 0, artd_nosuid = 0, inst_nosuid = 0;

    if (bit_execmem) {
        probe_selinux_access_av("u:r:system_server:s0", "u:r:system_server:s0", cls_proc,
                                &edge_rc, &edge_err, &edge_allow, &edge_fl, &edge_seq);
        if (edge_rc > 0 && (edge_allow & bit_execmem)) ss_execmem = 1;

        probe_selinux_access_av("u:r:zygote:s0", "u:r:zygote:s0", cls_proc,
                                &edge_rc, &edge_err, &edge_allow, &edge_fl, &edge_seq);
        if (edge_rc > 0 && (edge_allow & bit_execmem)) zyg_execmem = 1;
    }
    if (cls_cap > 0 && bit_chroot) {
        probe_selinux_access_av("u:r:zygote:s0", "u:r:zygote:s0", cls_cap,
                                &edge_rc, &edge_err, &edge_allow, &edge_fl, &edge_seq);
        if (edge_rc > 0 && (edge_allow & bit_chroot)) zyg_chroot = 1;
    }
    if (cls_file > 0 && bit_file_open && bit_file_read) {
        probe_selinux_access_av("u:r:zygote:s0", "u:object_r:nsfs:s0", cls_file,
                                &edge_rc, &edge_err, &edge_allow, &edge_fl, &edge_seq);
        if (edge_rc > 0 && (edge_allow & (bit_file_open | bit_file_read)) == (bit_file_open | bit_file_read)) {
            zyg_nsfs_or = 1;
        }
    }
    if (cls_file > 0 && bit_file_exec) {
        probe_selinux_access_av("u:r:system_server:s0", "u:object_r:apk_data_file:s0", cls_file,
                                &edge_rc, &edge_err, &edge_allow, &edge_fl, &edge_seq);
        if (edge_rc > 0 && (edge_allow & bit_file_exec)) ss_apk_exec = 1;
    }
    if (cls_proc2 > 0 && bit_nosuid) {
        probe_selinux_access_av("u:r:artd:s0", "u:r:dex2oat:s0", cls_proc2,
                                &edge_rc, &edge_err, &edge_allow, &edge_fl, &edge_seq);
        if (edge_rc > 0 && (edge_allow & bit_nosuid)) artd_nosuid = 1;

        probe_selinux_access_av("u:r:installd:s0", "u:r:dex2oat:s0", cls_proc2,
                                &edge_rc, &edge_err, &edge_allow, &edge_fl, &edge_seq);
        if (edge_rc > 0 && (edge_allow & bit_nosuid)) inst_nosuid = 1;
    }

    /* 2a. /sys/fs/selinux/enforce O_RDONLY inside AppZygote */
    int enf_file_err = 0, enf_file_val = -1;
    {
        long efd_raw = hb::sys::openat(AT_FDCWD, "/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC, 0);
        if (efd_raw < 0) {
            enf_file_err = static_cast<int>(-efd_raw);
        } else {
            hb::ScopedFd efd(static_cast<int>(efd_raw));
            char ec = 0;
            if (hb::sys::read(efd.get(), &ec, 1) == 1) {
                if (ec == '0') enf_file_val = 0;
                else if (ec == '1') enf_file_val = 1;
            }
        }
    }

    /* 2b. /sys/fs/selinux/status ABI & deep fake_status penetration oracle */
    int st_open_err = 0, st_rd_ok = 0, st_mm_ok = 0, st_mm_err = 0;
    int st_mm_off_err = 0, st_mm_2pg_err = 0, st_mm_rw_err = 0, st_mprot_err = 0;
    int st_fstat_mismatch = 0, st_fdlink_mismatch = 0;
    int st_magic_ok = -1, st_pread_ok = -1;
    long long st_size = -1;
    int st_vmflags_ok = -1;
    char st_vmflags[96] = "";
    char st_fdlink[160] = "";
    az_se_status_t rs, ms;
    memset(&rs, 0, sizeof(rs));
    memset(&ms, 0, sizeof(ms));

    {
        long sfd_raw = hb::sys::openat(AT_FDCWD, "/sys/fs/selinux/status", O_RDONLY | O_CLOEXEC, 0);
        if (sfd_raw < 0) {
            st_open_err = static_cast<int>(-sfd_raw);
        } else {
            hb::ScopedFd sfd(static_cast<int>(sfd_raw));
            struct stat pst, fst;
            if (stat("/sys/fs/selinux/status", &pst) == 0 && fstat(sfd.get(), &fst) == 0) {
                st_size = static_cast<long long>(fst.st_size);
                if (pst.st_dev != fst.st_dev || pst.st_ino != fst.st_ino) st_fstat_mismatch = 1;
            }
            struct statfs sfs;
            if (fstatfs(sfd.get(), &sfs) == 0) {
                st_magic_ok = (static_cast<unsigned long>(sfs.f_type) == 0xf97cff8cUL) ? 1 : 0;
            }
            char fdp[64];
            snprintf(fdp, sizeof(fdp), "/proc/self/fd/%d", sfd.get());
            long rl = hb::sys::readlinkat(AT_FDCWD, fdp, st_fdlink, sizeof(st_fdlink) - 1u);
            if (rl > 0) {
                st_fdlink[rl] = '\0';
                if (strcmp(st_fdlink, "/sys/fs/selinux/status") != 0) st_fdlink_mismatch = 1;
            }

            if (hb::sys::read(sfd.get(), &rs, sizeof(rs)) == static_cast<long>(sizeof(rs))) {
                st_rd_ok = 1;
            }

            if (st_rd_ok) {
                uint32_t pbuf[4] = {0};
                long pr = hb::sys::pread64(sfd.get(), pbuf, sizeof(pbuf), 4);
                st_pread_ok = (pr == 16 && pbuf[0] == rs.sequence) ? 1 : 0;
            }

            {
                void *p = mmap(nullptr, pg, PROT_READ, MAP_SHARED, sfd.get(), 0);
                if (p != MAP_FAILED) {
                    hb::ScopedMmap mm(p, pg);
                    memcpy(&ms, mm.data(), sizeof(ms));
                    st_mm_ok = 1;

                    ScopedMallocStr sm;
                    if (hb_raw_read_file("/proc/self/smaps", sm.addr(), nullptr, nullptr) == 0 && sm) {
                        char hex_start[32];
                        size_t hlen = static_cast<size_t>(
                            snprintf(hex_start, sizeof(hex_start), "%08lx-",
                                     static_cast<unsigned long>(reinterpret_cast<uintptr_t>(mm.data()))));
                        const char *hit = nullptr;
                        const char *scan = sm.get();
                        while (scan && *scan) {
                            if (strncmp(scan, hex_start, hlen) == 0) { hit = scan; break; }
                            const char *snl = strchr(scan, '\n');
                            scan = snl ? (snl + 1) : nullptr;
                        }
                        if (hit) {
                            const char *vf = strstr(hit, "VmFlags:");
                            if (vf) {
                                vf += 8;
                                while (*vf == ' ' || *vf == '\t') vf++;
                                const char *nl = strchr(vf, '\n');
                                size_t vl = nl ? static_cast<size_t>(nl - vf) : strlen(vf);
                                if (vl >= sizeof(st_vmflags)) vl = sizeof(st_vmflags) - 1u;
                                memcpy(st_vmflags, vf, vl);
                                st_vmflags[vl] = '\0';
                                bool has_io = (strstr(st_vmflags, "io") != nullptr);
                                bool has_pf = (strstr(st_vmflags, "pf") != nullptr);
                                bool has_de = (strstr(st_vmflags, "de") != nullptr);
                                bool has_dd = (strstr(st_vmflags, "dd") != nullptr);
                                bool has_mw = (strstr(st_vmflags, "mw") != nullptr);
                                st_vmflags_ok = (has_io && has_pf && has_de && has_dd && !has_mw) ? 1 : 0;
                            }
                        }
                    }

                    if (mprotect(mm.data(), pg, PROT_READ | PROT_WRITE) == 0) st_mprot_err = 0;
                    else st_mprot_err = errno;
                } else {
                    st_mm_err = errno;
                }
            }

            {
                void *p_rw = mmap(nullptr, pg, PROT_READ | PROT_WRITE, MAP_SHARED, sfd.get(), 0);
                if (p_rw != MAP_FAILED) { st_mm_rw_err = 0; (void)hb::sys::munmap(p_rw, pg); }
                else st_mm_rw_err = errno;

                void *p_off = mmap(nullptr, pg, PROT_READ, MAP_SHARED, sfd.get(), static_cast<off_t>(pg));
                if (p_off != MAP_FAILED) { st_mm_off_err = 0; (void)hb::sys::munmap(p_off, pg); }
                else st_mm_off_err = errno;

                void *p_2pg = mmap(nullptr, pg * 2u, PROT_READ, MAP_SHARED, sfd.get(), 0);
                if (p_2pg != MAP_FAILED) { st_mm_2pg_err = 0; (void)hb::sys::munmap(p_2pg, pg * 2u); }
                else st_mm_2pg_err = errno;
            }
        }
    }

    /* 2c. Secondary unhooked selinuxfs endpoints (create/relabel/member/user), sidtab & NETLINK_SELINUX telemetry */
    int unhooked_se_open_mask = 0, unhooked_se_hits = 0;
    char unhooked_se_ev[192] = "";
    {
        struct se_ep_spec {
            const char *name;
            const char *path;
            int bit;
            const char *pos_fmt;
            const char *neg_fmt;
            const char *ksu_fmt;
        };
        static const se_ep_spec k_eps[] = {
            { "create",  "/sys/fs/selinux/create",  1,
              "u:r:untrusted_app:s0 u:object_r:app_data_file:s0 %d",
              "u:r:_hb_no_type:s0 u:object_r:app_data_file:s0 %d",
              "u:r:ksu:s0 u:object_r:app_data_file:s0 %d" },
            { "relabel", "/sys/fs/selinux/relabel", 2,
              "u:r:untrusted_app:s0 u:object_r:app_data_file:s0 %d",
              "u:r:_hb_no_type:s0 u:object_r:app_data_file:s0 %d",
              "u:r:ksu:s0 u:object_r:app_data_file:s0 %d" },
            { "member",  "/sys/fs/selinux/member",  4,
              "u:r:untrusted_app:s0 u:object_r:app_data_file:s0 %d",
              "u:r:_hb_no_type:s0 u:object_r:app_data_file:s0 %d",
              "u:r:ksu:s0 u:object_r:app_data_file:s0 %d" },
            { "user",    "/sys/fs/selinux/user",    8,
              "u:r:untrusted_app:s0 u",
              "u:r:_hb_no_type:s0 u",
              "u:r:ksu:s0 u" },
        };
        for (size_t i = 0; i < sizeof(k_eps) / sizeof(k_eps[0]); ++i) {
            if (i < 3u && cls_file <= 0) continue;
            char p_pos[160], p_neg[160], p_ksu[160];
            if (i < 3u) {
                snprintf(p_pos, sizeof(p_pos), k_eps[i].pos_fmt, cls_file);
                snprintf(p_neg, sizeof(p_neg), k_eps[i].neg_fmt, cls_file);
                snprintf(p_ksu, sizeof(p_ksu), k_eps[i].ksu_fmt, cls_file);
            } else {
                snprintf(p_pos, sizeof(p_pos), "%s", k_eps[i].pos_fmt);
                snprintf(p_neg, sizeof(p_neg), "%s", k_eps[i].neg_fmt);
                snprintf(p_ksu, sizeof(p_ksu), "%s", k_eps[i].ksu_fmt);
            }
            int e_pos = 0, e_neg = 0, e_ksu = 0;
            int r_pos = probe_selinux_write_ep_once(k_eps[i].path, p_pos, &e_pos);
            if (r_pos > 0) {
                unhooked_se_open_mask |= k_eps[i].bit;
                int r_neg = probe_selinux_write_ep_once(k_eps[i].path, p_neg, &e_neg);
                if (r_neg < 0 && e_neg == EINVAL) {
                    int r_ksu = probe_selinux_write_ep_once(k_eps[i].path, p_ksu, &e_ksu);
                    if (r_ksu > 0) {
                        unhooked_se_hits++;
                        if (!unhooked_se_ev[0]) {
                            snprintf(unhooked_se_ev, sizeof(unhooked_se_ev),
                                     "selinuxfs/%s resolved privileged domain (rc=%d vs neg=EINVAL)",
                                     k_eps[i].name, r_ksu);
                        }
                    }
                }
            }
        }
    }

    int sidtab_entries = -1, sidtab_err = 0;
    {
        long sfd = hb::sys::openat(AT_FDCWD, "/sys/fs/selinux/ss/sidtab_hash_stats", O_RDONLY | O_CLOEXEC, 0);
        if (sfd < 0) {
            sidtab_err = static_cast<int>(-sfd);
        } else {
            hb::ScopedFd fd(static_cast<int>(sfd));
            char sb[256] = "";
            long nr = hb::sys::read(fd.get(), sb, sizeof(sb) - 1u);
            if (nr > 0) {
                sb[nr] = '\0';
                int ent = -1;
                if (sscanf(sb, "entries: %d", &ent) == 1 && ent >= 0) sidtab_entries = ent;
            }
        }
    }

    int nl_selinux_bind_ok = 0, nl_selinux_err = 0;
    {
        constexpr int kNetlinkSelinux = 7;
        constexpr uint32_t kSelnlGrpPolicyloadMask = 1u << 1; /* SELNL_GRP_POLICYLOAD = 2 */
        int nfd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, kNetlinkSelinux);
        if (nfd < 0) {
            nl_selinux_err = errno;
        } else {
            hb::ScopedFd fd(nfd);
            struct sockaddr_nl sa;
            memset(&sa, 0, sizeof(sa));
            sa.nl_family = AF_NETLINK;
            sa.nl_groups = kSelnlGrpPolicyloadMask;
            if (bind(fd.get(), reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) == 0) {
                nl_selinux_bind_ok = 1;
            } else {
                nl_selinux_err = errno;
            }
        }
    }

    /* 3. Mountinfo summary + J4 lightweight C1/C4 + KSM-T6 RO scope fp + TSY-T2 cgroup/prio */
    ScopedMallocStr mibuf;
    int mi_lines = -1, ro_lines = 0, dbg_cnt = 0;
    uint32_t ro_hash = 0;
    int az_erofs_anom = 0, az_rename_anom = 0;
    bool has_mibuf = (hb_raw_read_file("/proc/self/mountinfo", mibuf.addr(), nullptr, nullptr) == 0 && mibuf);
    if (has_mibuf) {
        ro_hash = hb_hash_ro_mountinfo_buf(mibuf.get(), &mi_lines, &ro_lines, &dbg_cnt);
        probe_light_erofs_and_rename(mibuf.get(), &az_erofs_anom, &az_rename_anom);
    }

    int cg_avail = 0, cg_self_err = 0, cg_active_other = 0, cg_prio_vis_other = 0, cg_split_hits = 0;
    char cg_base[64] = "", cg_split_list[256] = "";
    probe_az_cgroup_prio_split(uid, &cg_avail, cg_base, sizeof(cg_base),
                               &cg_self_err, &cg_active_other, &cg_prio_vis_other,
                               &cg_split_hits, cg_split_list, sizeof(cg_split_list));
    bool cg_selective = (cg_split_hits > 0 && cg_prio_vis_other > 0);
    bool cg_global_blanket = (cg_active_other >= 3 && cg_prio_vis_other == 0 &&
                              cg_split_hits == cg_active_other);

    uint64_t dur = hb_monotonic_us() - t0;
    char ro_hash_hex[16];
    snprintf(ro_hash_hex, sizeof(ro_hash_hex), "0x%08x", ro_hash);

    hb::SafeJsonWriter jw(8192);
    jw.begin_obj();
    jw.kv_str("role", "app_zygote", false);
    jw.kv_i64("pid", pid, true);
    jw.kv_i64("uid", uid, true);
    jw.kv_str("selinuxCtx", se_ctx, true);
    jw.kv_u64("durationUs", dur, true);

    jw.key("cls", true);
    jw.begin_obj();
    jw.kv_i64("proc", cls_proc, false);
    jw.kv_i64("proc2", cls_proc2, true);
    jw.kv_i64("cap", cls_cap, true);
    jw.kv_i64("file", cls_file, true);
    jw.end_obj();

    jw.key("ctxOracle", true);
    jw.begin_obj();
    jw.kv_i64("posRc", ctx_pos_rc, false);
    jw.kv_i64("negRc", ctx_neg_rc, true);
    jw.kv_i64("negErr", ctx_neg_err, true);
    jw.kv_i64("unshareLockRc", ctx_unshare_rc, true);
    jw.kv_i64("lsposedFileRc", ctx_lspfile_rc, true);
    jw.kv_i64("ksuRc", ctx_ksu_rc, true);
    jw.kv_i64("ksuFileRc", ctx_ksufile_rc, true);
    jw.kv_i64("adbrootRc", ctx_adbroot_rc, true);
    jw.kv_i64("magiskRc", ctx_mag_rc, true);
    jw.kv_i64("magiskFileRc", ctx_magfile_rc, true);
    jw.end_obj();

    write_av_obj(jw, "accSu", acc_su_rc, acc_su_err, acc_su_allow, acc_su_flags, acc_su_seq);
    write_av_obj(jw, "accKsu", acc_ksu_rc, acc_ksu_err, acc_ksu_allow, acc_ksu_flags, acc_ksu_seq);
    write_av_obj(jw, "accMagisk", acc_mag_rc, acc_mag_err, acc_mag_allow, acc_mag_flags, acc_mag_seq);
    write_av_obj(jw, "accBase", acc_base_rc, acc_base_err, acc_base_allow, acc_base_flags, acc_base_seq);

    jw.key("edges", true);
    jw.begin_obj();
    jw.kv_i64("ssExecmem", ss_execmem, false);
    jw.kv_i64("zygExecmem", zyg_execmem, true);
    jw.kv_i64("zygChroot", zyg_chroot, true);
    jw.kv_i64("zygNsfsOr", zyg_nsfs_or, true);
    jw.kv_i64("ssApkExec", ss_apk_exec, true);
    jw.kv_i64("artdNosuid", artd_nosuid, true);
    jw.kv_i64("instNosuid", inst_nosuid, true);
    jw.end_obj();

    jw.kv_i64("enfFileErr", enf_file_err, true);
    jw.kv_i64("enfFileVal", enf_file_val, true);
    jw.kv_i64("statusOpenErr", st_open_err, true);
    jw.kv_i64("fstatMismatch", st_fstat_mismatch, true);
    jw.kv_i64("fdlinkMismatch", st_fdlink_mismatch, true);
    jw.kv_str("fdlink", st_fdlink, true);
    jw.kv_i64("stMagicOk", st_magic_ok, true);
    jw.kv_i64("stSize", st_size, true);
    jw.kv_i64("stPreadOk", st_pread_ok, true);
    jw.kv_i64("rdOk", st_rd_ok, true);
    jw.kv_u64("rdSeq", rs.sequence, true);
    jw.kv_u64("rdEnf", rs.enforcing, true);
    jw.kv_u64("rdPl", rs.policyload, true);
    jw.kv_i64("mmOk", st_mm_ok, true);
    jw.kv_i64("mmErr", st_mm_err, true);
    jw.kv_u64("mmSeq", ms.sequence, true);
    jw.kv_u64("mmEnf", ms.enforcing, true);
    jw.kv_u64("mmPl", ms.policyload, true);
    jw.kv_i64("mmOffErr", st_mm_off_err, true);
    jw.kv_i64("mm2PgErr", st_mm_2pg_err, true);
    jw.kv_i64("mmRwErr", st_mm_rw_err, true);
    jw.kv_i64("mprotErr", st_mprot_err, true);
    jw.kv_i64("vmFlagsOk", st_vmflags_ok, true);
    jw.kv_str("vmFlags", st_vmflags, true);
    jw.kv_i64("unhookedSeOpenMask", unhooked_se_open_mask, true);
    jw.kv_i64("unhookedSeHits", unhooked_se_hits, true);
    jw.kv_str("unhookedSeEv", unhooked_se_ev, true);
    jw.kv_i64("sidtabEntries", sidtab_entries, true);
    jw.kv_i64("sidtabErr", sidtab_err, true);
    jw.kv_i64("nlSelinuxBindOk", nl_selinux_bind_ok, true);
    jw.kv_i64("nlSelinuxErr", nl_selinux_err, true);
    jw.kv_i64("mountinfoLines", mi_lines, true);
    jw.kv_i64("roMountLines", ro_lines, true);
    jw.kv_str("roMountHash", ro_hash_hex, true);
    jw.kv_i64("nonStdDebugfs", dbg_cnt, true);
    jw.kv_i64("erofsAnom", az_erofs_anom, true);
    jw.kv_i64("renameAnom", az_rename_anom, true);

    jw.key("cgPrioSplit", true);
    jw.begin_obj();
    jw.kv_bool("avail", cg_avail != 0, false);
    jw.kv_str("base", cg_base, true);
    jw.kv_i64("selfErr", cg_self_err, true);
    jw.kv_i64("activeOther", cg_active_other, true);
    jw.kv_i64("prioVisibleOther", cg_prio_vis_other, true);
    jw.kv_i64("splitHits", cg_split_hits, true);
    jw.kv_bool("selective", cg_selective, true);
    jw.kv_bool("globalBlanket", cg_global_blanket, true);
    jw.kv_str("splitList", cg_split_list, true);
    jw.end_obj();

    jw.key("roScope", true);
    if (has_mibuf) {
        hb_write_ro_scope_fp_json(mibuf.get(), jw);
    } else {
        jw.begin_obj();
        jw.end_obj();
    }
    jw.end_obj();

    return jw.release_c_str();
}

char *hb_run_isolated_view_json_alloc(void) {
    uint64_t t0 = hb_monotonic_us();
    int pid = static_cast<int>(getpid());
    int uid = static_cast<int>(getuid());
    char se_ctx[128] = "";
    {
        ScopedMallocStr cbuf;
        size_t clen = 0;
        if (hb_raw_read_file("/proc/self/attr/current", cbuf.addr(), &clen, nullptr) == 0 && cbuf) {
            char *s = cbuf.get();
            while (clen > 0 && (s[clen - 1] == '\n' || s[clen - 1] == '\0')) s[--clen] = '\0';
            snprintf(se_ctx, sizeof(se_ctx), "%s", s);
        }
    }

    ScopedMallocStr mibuf;
    int mi_lines = -1, ro_lines = 0, dbg_cnt = 0;
    uint32_t ro_hash = 0;
    int erofs_anom = 0, rename_anom = 0;
    int ps_avail = 0, ps_tmpfs = 0, ps_checked = 0, ps_present = 0, ps_hits = 0, ps_prio = 0;
    char ps_hit_list[320] = "";
    bool has_mibuf = (hb_raw_read_file("/proc/self/mountinfo", mibuf.addr(), nullptr, nullptr) == 0 && mibuf);
    if (has_mibuf) {
        ro_hash = hb_hash_ro_mountinfo_buf(mibuf.get(), &mi_lines, &ro_lines, &dbg_cnt);
        probe_light_erofs_and_rename(mibuf.get(), &erofs_anom, &rename_anom);
        probe_iso_tosya_profile_split(uid, mibuf.get(), &ps_avail, &ps_tmpfs, &ps_checked,
                                      &ps_present, &ps_hits, &ps_prio, ps_hit_list, sizeof(ps_hit_list));
    }

    uint64_t dur = hb_monotonic_us() - t0;
    char ro_hash_hex[16];
    snprintf(ro_hash_hex, sizeof(ro_hash_hex), "0x%08x", ro_hash);

    hb::SafeJsonWriter jw(4096);
    jw.begin_obj();
    jw.kv_str("role", "isolated_app", false);
    jw.kv_i64("pid", pid, true);
    jw.kv_i64("uid", uid, true);
    jw.kv_str("selinuxCtx", se_ctx, true);
    jw.kv_u64("durationUs", dur, true);
    jw.kv_i64("mountinfoLines", mi_lines, true);
    jw.kv_i64("roMountLines", ro_lines, true);
    jw.kv_str("roMountHash", ro_hash_hex, true);
    jw.kv_i64("nonStdDebugfs", dbg_cnt, true);
    jw.kv_i64("erofsAnom", erofs_anom, true);
    jw.kv_i64("renameAnom", rename_anom, true);

    jw.key("profileSplit", true);
    jw.begin_obj();
    jw.kv_bool("avail", ps_avail != 0, false);
    jw.kv_i64("curTmpfs", ps_tmpfs, true);
    jw.kv_i64("checked", ps_checked, true);
    jw.kv_i64("profilePresent", ps_present, true);
    jw.kv_i64("splitHits", ps_hits, true);
    jw.kv_i64("prioHiddenHits", ps_prio, true);
    jw.kv_str("hits", ps_hit_list, true);
    jw.end_obj();

    jw.key("roScope", true);
    if (has_mibuf) {
        hb_write_ro_scope_fp_json(mibuf.get(), jw);
    } else {
        jw.begin_obj();
        jw.end_obj();
    }
    jw.end_obj();

    return jw.release_c_str();
}

} // extern "C"
