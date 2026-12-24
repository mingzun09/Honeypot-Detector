#define _GNU_SOURCE
#include "hb_internal.h"

#include <ctype.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif

/* ============================================================================
 * [B2] LinkerBlockAllocator LIFO Hole + Pure UI-less Closed-Loop Audit
 * Runs inside short-lived UI-less process (:probe_b2) or CLI fork() child.
 * ============================================================================ */
typedef struct {
    int count;
    unsigned long long adds;
    unsigned long long subs;
    uintptr_t libc_base;
    char linker_path[256];
    uintptr_t linker_base;
} dl_stats_t;

static int b2_dl_stats_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    dl_stats_t *st = (dl_stats_t *)data;
    st->count++;
    st->adds = info->dlpi_adds;
    st->subs = info->dlpi_subs;
    if (info->dlpi_name) {
        if (strstr(info->dlpi_name, "/libc.so") != NULL) {
            st->libc_base = (uintptr_t)info->dlpi_addr;
        }
        if (strstr(info->dlpi_name, "/linker64") != NULL) {
            snprintf(st->linker_path, sizeof(st->linker_path), "%s", info->dlpi_name);
            st->linker_base = (uintptr_t)info->dlpi_addr;
        }
    }
    return 0;
}

static int find_elf_sym_addr(const char *path, uintptr_t base, const char *sym, uintptr_t *out) {
    long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat((int)fd, &st) != 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
        return -1;
    }
    uint8_t *m = (uint8_t *)mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, (int)fd, 0);
    hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
    if (m == MAP_FAILED) return -1;

    int rc = -1;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)m;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) == 0 &&
        eh->e_shoff > 0 && eh->e_shnum > 0 && eh->e_shnum < 256 &&
        eh->e_shoff + (uint64_t)eh->e_shnum * eh->e_shentsize <= (uint64_t)st.st_size) {
        const Elf64_Shdr *shdrs = (const Elf64_Shdr *)(m + eh->e_shoff);
        for (int i = 0; i < eh->e_shnum; i++) {
            if (shdrs[i].sh_type != SHT_SYMTAB || shdrs[i].sh_link >= eh->e_shnum) continue;
            const Elf64_Shdr *str_sh = &shdrs[shdrs[i].sh_link];
            if (shdrs[i].sh_offset + shdrs[i].sh_size > (uint64_t)st.st_size) continue;
            if (str_sh->sh_offset + str_sh->sh_size > (uint64_t)st.st_size) continue;
            const Elf64_Sym *syms = (const Elf64_Sym *)(m + shdrs[i].sh_offset);
            size_t n = shdrs[i].sh_size / sizeof(Elf64_Sym);
            const char *strs = (const char *)(m + str_sh->sh_offset);
            size_t strsz = str_sh->sh_size;
            for (size_t j = 0; j < n; j++) {
                if (syms[j].st_name >= strsz || syms[j].st_value == 0) continue;
                const char *nm = strs + syms[j].st_name;
                if (strcmp(nm, sym) == 0) {
                    *out = base + (uintptr_t)syms[j].st_value;
                    rc = 0;
                    break;
                }
            }
            if (rc == 0) break;
        }
    }
    munmap(m, (size_t)st.st_size);
    return rc;
}

/* Dynamically discover soinfo::next and soinfo::base offsets by verifying libc_base in solist! */
typedef struct {
    int verified;
    uintptr_t solist_head;
    size_t next_off;
    size_t base_off;
    int node_count;
    uintptr_t min_node;
    uintptr_t max_node;
    uintptr_t tail_node;
} solist_walk_t;

static int try_walk_solist(const hb_proc_snap_t *snap, uintptr_t head, uintptr_t libc_base,
                           size_t next_off, size_t base_off, solist_walk_t *out) {
    memset(out, 0, sizeof(*out));
    out->solist_head = head;
    out->next_off = next_off;
    out->base_off = base_off;

    uintptr_t cur = head;
    int found_libc = 0;
    int steps = 0;
    while (cur != 0 && steps < 1024) {
        uintptr_t c = hb_strip_data_ptr(cur);
        if (!hb_is_range_readable(snap, c, 256)) return 0;
        const hb_vma_t *v = hb_find_vma(snap, c, 0);
        if (!v || (strstr(v->path, "linker_alloc") == NULL &&
                   strstr(v->path, "linker64") == NULL &&
                   strcmp(v->path, "[anon:.bss]") != 0)) {
            if (steps > 0) return 0;
        }
        uint8_t node_buf[256];
        if (hb_safe_copy_from_self((const void *)cur, node_buf, sizeof(node_buf)) != 0) return 0;
        if (steps > 0) {
            if (out->min_node == 0 || c < out->min_node) out->min_node = c;
            if (c > out->max_node) out->max_node = c;
        }
        uintptr_t bval = 0, nxt = 0;
        memcpy(&bval, node_buf + base_off, sizeof(bval));
        memcpy(&nxt, node_buf + next_off, sizeof(nxt));
        if (libc_base != 0 && bval == libc_base) found_libc = 1;
        out->tail_node = c;
        out->node_count++;
        steps++;
        if (nxt == cur) return 0;
        cur = nxt;
    }
    if (found_libc && steps >= 3 && steps < 1024) {
        out->verified = 1;
        return 1;
    }
    return 0;
}

static void probe_solist_layout(const hb_proc_snap_t *snap, uintptr_t solist_sym_addr,
                                uintptr_t libc_base, solist_walk_t *out) {
    memset(out, 0, sizeof(*out));
    if (!hb_is_range_readable(snap, solist_sym_addr, sizeof(uintptr_t))) return;
    uintptr_t head = 0;
    if (hb_safe_copy_from_self((const void *)solist_sym_addr, &head, sizeof(head)) != 0) return;
    if (!head || !hb_is_range_readable(snap, head, 256)) return;

    /* Common AOSP ARM64 LP64 soinfo field offsets:
     * base is typically at offset 0x10 (after phdr, phnum), next is at 0x28 or 0x20 or 0x30 */
    static const size_t k_base_offs[] = { 0x10, 0x18, 0x08 };
    static const size_t k_next_offs[] = { 0x28, 0x20, 0x30, 0x38, 0x40, 0x48, 0x50, 0x58, 0x60 };
    for (size_t bi = 0; bi < sizeof(k_base_offs) / sizeof(k_base_offs[0]); bi++) {
        for (size_t ni = 0; ni < sizeof(k_next_offs) / sizeof(k_next_offs[0]); ni++) {
            if (try_walk_solist(snap, head, libc_base, k_next_offs[ni], k_base_offs[bi], out)) {
                return;
            }
        }
    }
}

static uintptr_t find_soinfo_by_base(const hb_proc_snap_t *snap, const solist_walk_t *sw, uintptr_t target_base) {
    if (!sw->verified || target_base == 0) return 0;
    uintptr_t cur = sw->solist_head;
    for (int steps = 0; cur != 0 && steps < 1024; steps++) {
        uintptr_t c = hb_strip_data_ptr(cur);
        if (!hb_is_range_readable(snap, c, 256)) break;
        uint8_t node_buf[256];
        if (hb_safe_copy_from_self((const void *)cur, node_buf, sizeof(node_buf)) != 0) break;
        uintptr_t bval = 0, nxt = 0;
        memcpy(&bval, node_buf + sw->base_off, sizeof(bval));
        memcpy(&nxt, node_buf + sw->next_off, sizeof(nxt));
        if (bval == target_base) return c;
        if (nxt == cur) break;
        cur = nxt;
    }
    return 0;
}

typedef struct {
    const char *needle;
    uintptr_t found_base;
} find_lib_base_t;

static int find_lib_base_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    find_lib_base_t *fl = (find_lib_base_t *)data;
    if (info->dlpi_name && strstr(info->dlpi_name, fl->needle) != NULL) {
        fl->found_base = (uintptr_t)info->dlpi_addr;
        return 1;
    }
    return 0;
}

char *hb_run_b2_probe_json_alloc(const char *lib_a, const char *lib_b) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t dummy_rep;
    memset(&dummy_rep, 0, sizeof(dummy_rep));
    hb_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.rep = &dummy_rep;

    /* 1. Freeze clean Phase 0a snapshot inside UI-less :probe_b2 BEFORE dlopen! */
    hb_snapshot_init(&ctx);

    /* Count linker_alloc VMAs & dirty pages BEFORE dlopen */
    int la_vmas_before = 0;
    long la_ro_pd_before = 0;
    for (int i = 0; i < ctx.snap.vma_count; i++) {
        const hb_vma_t *v = &ctx.snap.vmas[i];
        if (strcmp(v->path, "[anon:linker_alloc]") == 0) {
            la_vmas_before++;
            if (v->r && !v->w && !v->x) la_ro_pd_before += v->private_dirty_kb;
        }
    }

    /* Check pure UI-less B4 (unregistered anon exec pages when hasGpuOrWebview==0!) */
    int pure_anon_exec = 0, pure_anon_elf = 0;
    char pure_ev[240] = "";
    size_t b2_pg = ctx.snap.page_size ? ctx.snap.page_size : 4096;
    for (int i = 0; i < ctx.snap.vma_count; i++) {
        const hb_vma_t *v = &ctx.snap.vmas[i];
        if (v->r && (v->end - v->start) >= sizeof(Elf64_Ehdr) &&
            v->start != ctx.snap.auxv.at_sysinfo_ehdr &&
            (v->path[0] == '\0' || (v->x && strncmp(v->path, "/memfd:", 7) == 0))) {
            unsigned char mc = 0;
            Elf64_Ehdr eh;
            if (mincore((void *)v->start, b2_pg, &mc) == 0 && (mc & 1) &&
                hb_safe_copy_from_self((const void *)v->start, &eh, sizeof(eh)) == 0 &&
                eh.e_ident[0] == 0x7f && eh.e_ident[1] == 'E' &&
                eh.e_ident[2] == 'L' && eh.e_ident[3] == 'F' &&
                eh.e_ident[EI_CLASS] == ELFCLASS64 && eh.e_machine == EM_AARCH64) {
                pure_anon_elf++;
                if (!pure_ev[0]) snprintf(pure_ev, sizeof(pure_ev), "UI-less anon ELF at 0x%lx", (unsigned long)v->start);
            }
        }
        if (!v->x) continue;
        if (strcmp(v->path, "[vdso]") == 0 || v->start == ctx.snap.auxv.at_sysinfo_ehdr) continue;
        if (hb_is_verified_art_jit(&ctx.snap, v)) continue;
        int in_dl = 0;
        for (int k = 0; k < ctx.snap.dl_seg_count; k++) {
            if (v->start >= ctx.snap.dl_segs[k].start && v->start < ctx.snap.dl_segs[k].end) {
                in_dl = 1; break;
            }
        }
        if (in_dl) continue;
        if (v->path[0] == '/' && strstr(v->path, "(deleted)") == NULL &&
            strncmp(v->path, "/memfd:", 7) != 0 &&
            (strstr(v->path, ".odex") || strstr(v->path, ".oat") || strstr(v->path, ".vdex") ||
             strstr(v->path, ".apk") || strstr(v->path, "/bin/"))) {
            continue;
        }
        pure_anon_exec++;
        if (!pure_ev[0]) {
            snprintf(pure_ev, sizeof(pure_ev), "UI-less unregistered exec VMA 0x%lx (%ldkB) %s",
                     (unsigned long)v->start, v->size_kb, v->path[0] ? v->path : "<unnamed>");
        }
    }

    /* 2. Collect dl_iterate_phdr baseline BEFORE active dlopen */
    dl_stats_t s0, s1, s2;
    memset(&s0, 0, sizeof(s0));
    memset(&s1, 0, sizeof(s1));
    memset(&s2, 0, sizeof(s2));
    dl_iterate_phdr(b2_dl_stats_cb, &s0);

    /* Resolve linker64 solist symbol (if present in .symtab) */
    uintptr_t solist_sym = 0;
    solist_walk_t sw_before;
    memset(&sw_before, 0, sizeof(sw_before));
    if (s0.linker_path[0]) {
        static const char *const k_solist_syms[] = {
            "__dl__ZL11solist_head", "_ZL11solist_head",
            "__dl__ZL6solist", "_ZL6solist", "solist"
        };
        for (size_t k = 0; k < sizeof(k_solist_syms) / sizeof(k_solist_syms[0]); k++) {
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
        find_lib_base_t fa = { "hb_dummy_a", 0 };
        dl_iterate_phdr(find_lib_base_cb, &fa);
        base_a = fa.found_base;
        if (sw_before.verified) si_a = find_soinfo_by_base(&ctx.snap, &sw_before, base_a);
    }
    if (hb) {
        find_lib_base_t fb = { "hb_dummy_b", 0 };
        dl_iterate_phdr(find_lib_base_cb, &fb);
        base_b = fb.found_base;
        if (sw_before.verified) si_b = find_soinfo_by_base(&ctx.snap, &sw_before, base_b);
    }

    /* Evaluate deterministic B2 invariants */
    int counter_mismatch = 0;
    if (s0.adds >= s0.subs) {
        unsigned long long expected = s0.adds - s0.subs;
        /* In Bionic, dlpi_adds counts loaded objects; minor delta <= 2 can occur for vdso/linker itself */
        if ((unsigned long long)s0.count > expected + 2ULL || expected > (unsigned long long)s0.count + 4ULL) {
            counter_mismatch = 1;
        }
    }

    int lifo_hole_hit = 0;
    long long delta_ab = 0;
    if (sw_before.verified && si_a != 0 && si_b != 0) {
        delta_ab = (long long)si_b - (long long)si_a;
        long long abs_d = delta_ab >= 0 ? delta_ab : -delta_ab;
        /* LIFO hole pop: A1 landed strictly inside historical live range (far below previous max_node)
         * AND A1 & A2 live in the SAME linker_alloc VMA yet are > 1 page apart (eliminates ASLR new-slab FP!) */
        const hb_vma_t *va = hb_find_vma(&ctx.snap, si_a, 0);
        const hb_vma_t *vb = hb_find_vma(&ctx.snap, si_b, 0);
        if (va != NULL && va == vb &&
            si_a > sw_before.min_node && si_a + ctx.snap.page_size < sw_before.max_node &&
            abs_d > (long long)ctx.snap.page_size) {
            lifo_hole_hit = 1;
        }
    }

    int pid = (int)getpid();
    int uid = (int)getuid();
    uint64_t dur = hb_monotonic_us() - t0;

    char esc_pure_ev[512];
    hb_json_escape_str(pure_ev, esc_pure_ev, sizeof(esc_pure_ev));

    char *out = (char *)malloc(4096);
    if (out) {
        snprintf(out, 4096,
            "{"
            "\"pid\":%d,\"uid\":%d,\"durationUs\":%llu,\"hasGpuOrWebview\":%s,"
            "\"dlCount0\":%d,\"adds0\":%llu,\"subs0\":%llu,"
            "\"dlCount1\":%d,\"adds1\":%llu,\"subs1\":%llu,"
            "\"dlCount2\":%d,\"adds2\":%llu,\"subs2\":%llu,"
            "\"haOk\":%s,\"hbOk\":%s,"
            "\"solistVerified\":%s,\"solistNodes0\":%d,"
            "\"minNode0\":\"0x%lx\",\"maxNode0\":\"0x%lx\","
            "\"siA\":\"0x%lx\",\"siB\":\"0x%lx\",\"deltaAB\":%lld,"
            "\"laVmasBefore\":%d,\"laRoDirtyBeforeKb\":%ld,"
            "\"counterMismatch\":%d,\"lifoHoleHit\":%d,"
            "\"pureAnonElf\":%d,\"pureAnonExec\":%d,\"pureEv\":\"%s\""
            "}",
            pid, uid, (unsigned long long)dur,
            ctx.snap.has_gpu_or_webview ? "true" : "false",
            s0.count, s0.adds, s0.subs,
            s1.count, s1.adds, s1.subs,
            s2.count, s2.adds, s2.subs,
            ha ? "true" : "false", hb ? "true" : "false",
            sw_before.verified ? "true" : "false", sw_before.node_count,
            (unsigned long)sw_before.min_node, (unsigned long)sw_before.max_node,
            (unsigned long)si_a, (unsigned long)si_b, delta_ab,
            la_vmas_before, la_ro_pd_before,
            counter_mismatch, lifo_hole_hit,
            pure_anon_elf, pure_anon_exec, esc_pure_ev);
    }

    hb_snapshot_free(&ctx.snap);
    return out;
}

/* ============================================================================
 * [D1 + D2 + B9] AppZygote (u:r:app_zygote:s0, UID 90xxx) Dynamic SELinux Oracle
 *                (J2 KSU late-load / ZN-1 / LSP-B2) & IsolatedApp (99xxx) View
 * ============================================================================ */
static int read_selinux_int(const char *path, int fallback) {
    char *buf = NULL;
    if (hb_raw_read_file(path, &buf, NULL, NULL) != 0 || !buf) return fallback;
    int v = atoi(buf);
    free(buf);
    return (v > 0) ? v : fallback;
}

static uint32_t read_selinux_perm_bit(const char *cls_name, const char *perm_name) {
    char p[160];
    snprintf(p, sizeof(p), "/sys/fs/selinux/class/%s/perms/%s", cls_name, perm_name);
    int idx = read_selinux_int(p, 0);
    if (idx <= 0 || idx > 32) return 0u;
    return 1u << (idx - 1);
}

static void probe_selinux_context_exists(const char *ctx_str, int *out_rc, int *out_err) {
    *out_rc = -1;
    *out_err = 0;
    long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)"/sys/fs/selinux/context",
                              O_RDWR | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) {
        *out_err = (int)(-fd);
        return;
    }
    long w = write((int)fd, ctx_str, strlen(ctx_str));
    if (w < 0) {
        *out_rc = -1;
        *out_err = errno;
    } else {
        *out_rc = (int)w;
    }
    hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
}

static void probe_selinux_access_av(
    const char *sctx, const char *tctx, int tclass,
    int *out_rc, int *out_err, uint32_t *out_allowed, uint32_t *out_flags, uint32_t *out_seqno
) {
    *out_rc = -1;
    *out_err = 0;
    *out_allowed = 0;
    *out_flags = 0;
    if (out_seqno) *out_seqno = 0;
    if (tclass <= 0) {
        *out_err = EINVAL;
        return;
    }

    long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)"/sys/fs/selinux/access",
                              O_RDWR | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) {
        *out_err = (int)(-fd);
        return;
    }
    char req[256];
    int rlen = snprintf(req, sizeof(req), "%s %s %d", sctx, tctx, tclass);
    if (rlen < 0) rlen = 0;
    if ((size_t)rlen >= sizeof(req)) rlen = (int)sizeof(req) - 1;
    long w = write((int)fd, req, (size_t)rlen);
    if (w < 0) {
        *out_rc = -1;
        *out_err = errno;
    } else {
        *out_rc = (int)w;
        char resp[128] = "";
        long r = read((int)fd, resp, sizeof(resp) - 1);
        if (r > 0) {
            resp[r] = '\0';
            unsigned int allowed = 0, decided = 0, aa = 0, ad = 0, seq = 0, fl = 0;
            int n = sscanf(resp, "%x %x %x %x %u %x", &allowed, &decided, &aa, &ad, &seq, &fl);
            if (n >= 1) *out_allowed = allowed;
            if (n >= 5 && out_seqno) *out_seqno = seq;
            if (n >= 6) *out_flags = fl;
        }
    }
    hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
}

static int mountinfo_has_mountpoint(const char *mibuf, const char *target_mp) {
    if (!mibuf || !target_mp) return 0;
    size_t tlen = strlen(target_mp);
    const char *p = mibuf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char tmp[512];
        if (len >= sizeof(tmp)) len = sizeof(tmp) - 1;
        memcpy(tmp, p, len);
        tmp[len] = '\0';
        int mid = 0, pid = 0;
        unsigned maj = 0, min = 0;
        char root[96] = "", mp[192] = "", opts[96] = "";
        if (sscanf(tmp, "%d %d %u:%u %95s %191s %95s", &mid, &pid, &maj, &min, root, mp, opts) == 7) {
            if (strlen(mp) == tlen && strcmp(mp, target_mp) == 0) return 1;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return 0;
}

static int probe_light_erofs_and_rename(const char *mibuf, int *out_erofs_anom, int *out_rename_anom) {
    int erofs_anom = 0, rename_anom = 0;
    static const char *const k_dirs[] = { "/vendor/etc/display", "/system/etc" };
    for (size_t i = 0; i < 2; i++) {
        if (mountinfo_has_mountpoint(mibuf, k_dirs[i])) continue;
        struct statfs sfs;
        if (statfs(k_dirs[i], &sfs) != 0 || (unsigned long)sfs.f_type != EROFS_SUPER_MAGIC_V1) continue;
        long dfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)k_dirs[i],
                                   O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
        if (dfd < 0) continue;
        char dbuf[4096];
        long nr = hb_raw_syscall6(__NR_getdents64, dfd, (long)(uintptr_t)dbuf, sizeof(dbuf), 0, 0, 0);
        int checked = 0;
        for (long pos = 0; pos < nr && checked < 48; ) {
            const hb_dirent64_t *de = (const hb_dirent64_t *)(dbuf + pos);
            if (de->d_reclen == 0 || pos + de->d_reclen > nr) break;
            pos += de->d_reclen;
            if (de->d_name[0] == '.') continue;
            hb_statx_t stx;
            if (hb_raw_statx((int)dfd, de->d_name, AT_SYMLINK_NOFOLLOW,
                             HB_STATX_BASIC_STATS | HB_STATX_BTIME, &stx) == 0 && S_ISREG(stx.stx_mode)) {
                checked++;
                uint64_t fsm = stx.stx_attributes_mask & HB_FS_ATTR_MASK_FILTER;
                if (fsm != (HB_STATX_ATTR_COMPRESSED | HB_STATX_ATTR_IMMUTABLE) ||
                    (stx.stx_attributes & HB_STATX_ATTR_IMMUTABLE) == 0 ||
                    (stx.stx_mask & HB_STATX_BTIME) != 0) {
                    erofs_anom++;
                }
            }
        }
        hb_raw_syscall6(__NR_close, dfd, 0, 0, 0, 0, 0);
    }

    /* J4: Lightweight C4 renameat2(276) across 4 RO parent->child pairs.
     * Skip any child directory that is already a declared mountpoint in /proc/self/mountinfo
     * (e.g. HyperOS 4 legitimate OEM read-only overlay on /product/etc or /vendor/etc)! */
    static const char *const k_pairs[4][2] = {
        { "/system", "/system/etc" },
        { "/system", "/system/bin" },
        { "/vendor", "/vendor/etc" },
        { "/product", "/product/etc" }
    };
    for (size_t i = 0; i < 4; i++) {
        if (mountinfo_has_mountpoint(mibuf, k_pairs[i][1])) continue;
        long pfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)k_pairs[i][0],
                                   O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
        long cfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)k_pairs[i][1],
                                   O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
        if (pfd >= 0 && cfd >= 0) {
            long r = hb_raw_syscall6(__NR_renameat2, pfd, (long)(uintptr_t)"_hb_no_p",
                                     cfd, (long)(uintptr_t)"_hb_no_c", 0, 0);
            if (r == -EXDEV) rename_anom++;
        }
        if (pfd >= 0) hb_raw_syscall6(__NR_close, pfd, 0, 0, 0, 0, 0);
        if (cfd >= 0) hb_raw_syscall6(__NR_close, cfd, 0, 0, 0, 0, 0);
    }

    if (out_erofs_anom) *out_erofs_anom = erofs_anom;
    if (out_rename_anom) *out_rename_anom = rename_anom;
    return 0;
}

/* ============================================================================
 * [KSM-T6] Shared RO Scope Fingerprint (Dir names hash + Hotspot statx/pread64)
 * Executed identically across Main (10xxx), AppZygote (90xxx), and Isolated (99xxx)
 * to catch Kasumi per-observer VIEW vs SPOOF splits with strict -EACCES exclusion!
 * ============================================================================ */
static int hb_cmp_cstr_ptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static uint64_t hb_fnv1a_64_bytes(uint64_t h, const uint8_t *data, size_t n) {
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)data[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static void hb_collect_ro_scope_fp_json(const char *mibuf, char *out, size_t out_cap) {
    static const char *const k_dirs[] = {
        "/system/etc", "/system/etc/security/cacerts", "/system/fonts", "/vendor/etc", "/product/etc",
        "/system_ext/app", "/product/app"
    };
    static const char *const k_files[] = {
        "/system/etc/hosts", "/system/bin/app_process64", "/system/lib64/libc.so",
        "/system/lib64/libart.so", "/system/fonts/Roboto-Regular.ttf",
        "/vendor/build.prop", "/system/build.prop", "/system/etc/selinux/plat_property_contexts",
        "/system_ext/app/SoterService/SoterService.apk",
        "/product/app/SoterService/SoterService.apk"
    };

    size_t len = 0;
    out[0] = '\0';
    len = hb_sb_appendf(out, out_cap, len, "{\"dirs\":[");

    for (size_t i = 0; i < sizeof(k_dirs) / sizeof(k_dirs[0]); i++) {
        const char *d = k_dirs[i];
        int acc = 0, cnt = 0, trunc = 0;
        uint64_t nhash = 0;

        /* Skip directories that are declared mountpoints (e.g. OEM overlay) so mount differences don't mix in */
        if (mountinfo_has_mountpoint(mibuf, d)) {
            acc = 0;
        } else {
            long dfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)d,
                                       O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
            if (dfd < 0) {
                acc = (dfd == -ENOENT) ? -1 : 0; /* -EACCES stays 0 (excluded from diff!) */
            } else {
                acc = 1;
                char **names = (char **)calloc(1024, sizeof(char *));
                char dbuf[8192];
                for (;;) {
                    long nr = hb_raw_syscall6(__NR_getdents64, dfd, (long)(uintptr_t)dbuf, sizeof(dbuf), 0, 0, 0);
                    if (nr <= 0) break;
                    for (long pos = 0; pos < nr; ) {
                        const hb_dirent64_t *de = (const hb_dirent64_t *)(dbuf + pos);
                        if (de->d_reclen == 0 || pos + de->d_reclen > nr) break;
                        pos += de->d_reclen;
                        if (de->d_name[0] == '.' &&
                            (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
                            continue;
                        }
                        if (names && cnt < 1024) {
                            names[cnt] = strdup(de->d_name);
                            if (names[cnt]) cnt++;
                        } else {
                            trunc = 1;
                        }
                    }
                }
                hb_raw_syscall6(__NR_close, dfd, 0, 0, 0, 0, 0);
                if (names && cnt > 0) {
                    qsort(names, (size_t)cnt, sizeof(char *), hb_cmp_cstr_ptr);
                    uint64_t h = 0xcbf29ce484222325ULL;
                    for (int k = 0; k < cnt; k++) {
                        h = hb_fnv1a_64_bytes(h, (const uint8_t *)names[k], strlen(names[k]) + 1);
                        free(names[k]);
                    }
                    nhash = h;
                }
                free(names);
            }
        }
        len = hb_sb_appendf(out, out_cap, len,
                            "%s{\"p\":\"%s\",\"acc\":%d,\"cnt\":%d,\"trunc\":%d,\"h\":\"%016llx\"}",
                            i ? "," : "", d, acc, cnt, trunc, (unsigned long long)nhash);
    }

    len = hb_sb_appendf(out, out_cap, len, "],\"files\":[");
    for (size_t i = 0; i < sizeof(k_files) / sizeof(k_files[0]); i++) {
        const char *f = k_files[i];
        int acc = 0, content_ok = 0;
        uint64_t sz = 0, ino = 0, chash = 0;
        int64_t mt = 0;

        hb_statx_t stx;
        long rc = hb_raw_statx(AT_FDCWD, f, AT_SYMLINK_NOFOLLOW, HB_STATX_BASIC_STATS, &stx);
        if (rc < 0) {
            acc = (rc == -ENOENT) ? -1 : 0;
        } else {
            acc = 1;
            sz = stx.stx_size;
            ino = stx.stx_ino;
            mt = stx.stx_mtime.tv_sec;
            long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)f,
                                      O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0, 0, 0);
            if (fd >= 0) {
                uint8_t buf[4096];
                long nr = hb_raw_syscall6(__NR_pread64, fd, (long)(uintptr_t)buf, sizeof(buf), 0, 0, 0);
                hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
                if (nr > 0) {
                    content_ok = 1;
                    chash = hb_fnv1a_64_bytes(0xcbf29ce484222325ULL, buf, (size_t)nr);
                }
            }
        }
        len = hb_sb_appendf(out, out_cap, len,
                            "%s{\"p\":\"%s\",\"acc\":%d,\"sz\":%llu,\"ino\":%llu,\"mt\":%lld,\"cok\":%d,\"ch\":\"%016llx\"}",
                            i ? "," : "", f, acc, (unsigned long long)sz, (unsigned long long)ino,
                            (long long)mt, content_ok, (unsigned long long)chash);
    }
    len = hb_sb_appendf(out, out_cap, len, "]}");
}

/* ============================================================================
 * [TSY-T2] AppZygote Cgroup v2 Live Process (cgroup.events "populated 1")
 *          vs getpriority(-ESRCH), with Tosya vs fgetpriority discrimination!
 *
 * CRITICAL ZERO-FP RULES:
 *  1. NEVER use lstat(uid_<U>).st_nlink >= 3: uninstalled/exited apps leave
 *     stale empty pid_* subdirs with st_nlink >= 3 while populated == 0!
 *  2. Require reading uid_<U>/cgroup.events and observing "populated 1"
 *     (kernel-atomic subtree liveness; does not require dir getattr/stat).
 *  3. Self-anchor uid_<my_uid>/cgroup.events MUST read "populated 1"; if
 *     SELinux denies cgroup_v2:file read (-EACCES, stock AOSP / Android 18),
 *     degrade cleanly to avail=false (UNAVAILABLE) with 0% false positives.
 *  4. Track prioVisibleOther (other live populated-1 UIDs visible to
 *     getpriority) so selective Tosya hiding (prioVisibleOther > 0) is
 *     strictly separated from blanket fgetpriority (prioVisibleOther == 0).
 * ============================================================================ */
static int read_cgroup_populated(const char *ev_path, int *out_err) {
    if (out_err) *out_err = 0;
    long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)ev_path,
                              O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) {
        if (out_err) *out_err = (int)(-fd);
        return -1;
    }
    char buf[128];
    long nr = hb_raw_syscall6(__NR_read, fd, (long)(uintptr_t)buf, sizeof(buf) - 1, 0, 0, 0);
    hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
    if (nr <= 0) {
        if (out_err) *out_err = (nr < 0) ? (int)(-nr) : EIO;
        return -1;
    }
    buf[nr] = '\0';
    return (strstr(buf, "populated 1") != NULL) ? 1 : 0;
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
) {
    *out_avail = 0;
    *out_self_err = 0;
    *out_active_other = 0;
    *out_prio_visible_other = 0;
    *out_split_hits = 0;
    out_base[0] = '\0';
    out_split_list[0] = '\0';

    static const char *const k_bases[] = { "/sys/fs/cgroup/apps", "/sys/fs/cgroup" };
    const char *base = NULL;
    int last_err = ENOENT;
    for (size_t i = 0; i < 2; i++) {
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
    long user_id = (long)my_uid / 100000L;
    long u_start = user_id * 100000L + 10000L;
    long u_end   = u_start + 999L;
    size_t ll = 0;

    for (long u = u_start; u <= u_end; u++) {
        if (u == (long)my_uid) continue;
        char evp[128];
        snprintf(evp, sizeof(evp), "%s/uid_%ld/cgroup.events", base, u);
        if (read_cgroup_populated(evp, NULL) != 1) continue;
        (*out_active_other)++;

        long gp1 = hb_raw_syscall6(__NR_getpriority, PRIO_USER, u, 0, 0, 0, 0);
        if (gp1 >= 0) {
            (*out_prio_visible_other)++;
        } else if (gp1 == -ESRCH) {
            /* 2nd-pass anti-race confirmation (5ms gap): eliminate transient process teardown */
            struct timespec ts = { 0, 5000000L };
            nanosleep(&ts, NULL);
            long gp2 = hb_raw_syscall6(__NR_getpriority, PRIO_USER, u, 0, 0, 0, 0);
            if (gp2 == -ESRCH && read_cgroup_populated(evp, NULL) == 1) {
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
 * [TSY-T1] Isolated-Process /data/misc/profiles/{cur,ref} <-> /data/user{,_de}
 * Runs in ProbeIsolatedService (u:r:isolated_app forked from AppZygote, inheriting
 * Tosya app tag yet WITHOUT Zygote's appDataIsolation tmpfs mounts over profiles!).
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
) {
    *out_avail = 0;
    *out_cur_tmpfs = 0;
    *out_checked = 0;
    *out_profile_present = 0;
    *out_split_hits = 0;
    *out_prio_hidden = 0;
    out_hits[0] = '\0';

    if (mountinfo_has_mountpoint(mibuf, "/data/misc/profiles/cur") ||
        mountinfo_has_mountpoint(mibuf, "/data/user")) {
        *out_cur_tmpfs = 1;
        return;
    }

    long user_id = (long)iso_uid / 100000L;
    uid_t app_lo = (uid_t)(user_id * 100000L + 10000L);
    uid_t app_hi = (uid_t)(user_id * 100000L + 20000L);

    /* Self/reserved anchor calibration (never hidden by HMA/HMA-OSS/Tosya) */
    char self_pkg[128] = "com.scdetector.app";
    char *cmdbuf = NULL;
    size_t cmdlen = 0;
    if (hb_raw_read_file("/proc/self/cmdline", &cmdbuf, &cmdlen, NULL) == 0 && cmdbuf && cmdbuf[0]) {
        char *colon = strchr(cmdbuf, ':');
        if (colon) *colon = '\0';
        if (strchr(cmdbuf, '.') != NULL) snprintf(self_pkg, sizeof(self_pkg), "%s", cmdbuf);
        free(cmdbuf);
    }

    static const char *const k_anchors[] = {
        NULL, /* slot 0 filled with self_pkg */
        "com.android.providers.media.module",
        "com.google.android.providers.media.module",
        "com.android.systemui"
    };
    int anchor_ok = 0;
    for (size_t i = 0; i < 4; i++) {
        const char *ap = (i == 0) ? self_pkg : k_anchors[i];
        char ac[200], ar[200], au[200], ad[200];
        snprintf(ac, sizeof(ac), "/data/misc/profiles/cur/%ld/%s", user_id, ap);
        snprintf(ar, sizeof(ar), "/data/misc/profiles/ref/%s", ap);
        snprintf(au, sizeof(au), "/data/user/%ld/%s", user_id, ap);
        snprintf(ad, sizeof(ad), "/data/user_de/%ld/%s", user_id, ap);
        struct stat stc, str;
        if (lstat(ac, &stc) == 0 && S_ISDIR(stc.st_mode) &&
            lstat(ar, &str) == 0 && S_ISDIR(str.st_mode) &&
            hb_raw_syscall6(__NR_faccessat, AT_FDCWD, (long)(uintptr_t)au, F_OK, 0, 0, 0) == 0 &&
            hb_raw_syscall6(__NR_faccessat, AT_FDCWD, (long)(uintptr_t)ad, F_OK, 0, 0, 0) == 0) {
            anchor_ok = 1;
            break;
        }
    }
    char negp[200];
    snprintf(negp, sizeof(negp), "/data/misc/profiles/cur/%ld/com._hb_no_pkg_98765", user_id);
    struct stat st_neg;
    int neg_ok = (lstat(negp, &st_neg) < 0 && errno == ENOENT);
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
    for (size_t i = 0; i < sizeof(k_pkgs) / sizeof(k_pkgs[0]); i++) {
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
        long ru = hb_raw_syscall6(__NR_faccessat, AT_FDCWD, (long)(uintptr_t)pu, F_OK, 0, 0, 0);
        long rd = hb_raw_syscall6(__NR_faccessat, AT_FDCWD, (long)(uintptr_t)pd, F_OK, 0, 0, 0);
        if (ru == -ENOENT && rd == -ENOENT) {
            (*out_split_hits)++;
            long gp = hb_raw_syscall6(__NR_getpriority, PRIO_USER, (long)stc.st_uid, 0, 0, 0, 0);
            if (gp == -ESRCH) (*out_prio_hidden)++;
            if (*out_split_hits <= 8) {
                hl = hb_sb_appendf(out_hits, hits_cap, hl, "%s%s(uid=%u,prio=%ld)",
                                   *out_split_hits > 1 ? ", " : "", pkg, (unsigned)stc.st_uid, gp);
            }
        }
    }
}

char *hb_run_main_ro_scope_fp_json_alloc(void) {
    char *mibuf = NULL;
    hb_raw_read_file("/proc/self/mountinfo", &mibuf, NULL, NULL);
    char *out = (char *)malloc(4096);
    if (out) {
        hb_collect_ro_scope_fp_json(mibuf, out, 4096);
    }
    free(mibuf);
    return out;
}

struct az_se_status_t {
    uint32_t version;
    uint32_t sequence;
    uint32_t enforcing;
    uint32_t policyload;
    uint32_t deny_unknown;
};

char *hb_run_appzygote_probe_json_alloc(void) {
    uint64_t t0 = hb_monotonic_us();
    long pg_l = sysconf(_SC_PAGESIZE);
    size_t pg = (pg_l > 0) ? (size_t)pg_l : 4096;

    int pid = (int)getpid();
    int uid = (int)getuid();
    char se_ctx[128] = "";
    char *cbuf = NULL;
    size_t clen = 0;
    if (hb_raw_read_file("/proc/self/attr/current", &cbuf, &clen, NULL) == 0 && cbuf) {
        while (clen > 0 && (cbuf[clen - 1] == '\n' || cbuf[clen - 1] == '\0')) cbuf[--clen] = '\0';
        snprintf(se_ctx, sizeof(se_ctx), "%s", cbuf);
        free(cbuf);
    }

    /* 0. Dynamic SELinux class/perm resolution (zero hardcoded numbers across Android 13-18!) */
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

    /* 1a. /sys/fs/selinux/context existence oracle (J2 + ZN-1 + LSP-B2) with positive & negative controls */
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

    /* 1b. DirtySepolicy / compute_av bitmask + avd.seqno (5th field!) oracle */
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

    /* 2a. /sys/fs/selinux/enforce O_RDONLY inside AppZygote (J2 cross-check) */
    int enf_file_err = 0, enf_file_val = -1;
    long efd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)"/sys/fs/selinux/enforce",
                               O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (efd < 0) {
        enf_file_err = (int)(-efd);
    } else {
        char ec = 0;
        if (hb_raw_syscall6(__NR_read, efd, (long)(uintptr_t)&ec, 1, 0, 0, 0) == 1) {
            if (ec == '0') enf_file_val = 0;
            else if (ec == '1') enf_file_val = 1;
        }
        hb_raw_syscall6(__NR_close, efd, 0, 0, 0, 0, 0);
    }

    /* 2b. /sys/fs/selinux/status ABI & deep fake_status penetration oracle (J2) */
    int st_open_err = 0, st_rd_ok = 0, st_mm_ok = 0, st_mm_err = 0;
    int st_mm_off_err = 0, st_mm_2pg_err = 0, st_mm_rw_err = 0, st_mprot_err = 0;
    int st_fstat_mismatch = 0, st_fdlink_mismatch = 0;
    int st_magic_ok = -1, st_pread_ok = -1;
    long long st_size = -1;
    int st_vmflags_ok = -1;
    char st_vmflags[96] = "";
    char st_fdlink[160] = "";
    struct az_se_status_t rs, ms;
    memset(&rs, 0, sizeof(rs));
    memset(&ms, 0, sizeof(ms));

    long sfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)"/sys/fs/selinux/status",
                               O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (sfd < 0) {
        st_open_err = (int)(-sfd);
    } else {
        struct stat pst, fst;
        if (stat("/sys/fs/selinux/status", &pst) == 0 && fstat((int)sfd, &fst) == 0) {
            st_size = (long long)fst.st_size;
            if (pst.st_dev != fst.st_dev || pst.st_ino != fst.st_ino) st_fstat_mismatch = 1;
        }
        struct statfs sfs;
        if (fstatfs((int)sfd, &sfs) == 0) {
            st_magic_ok = ((unsigned long)sfs.f_type == 0xf97cff8cUL) ? 1 : 0; /* SELINUX_MAGIC */
        }
        char fdp[64];
        snprintf(fdp, sizeof(fdp), "/proc/self/fd/%ld", sfd);
        long rl = hb_raw_syscall6(__NR_readlinkat, AT_FDCWD, (long)(uintptr_t)fdp,
                                  (long)(uintptr_t)st_fdlink, sizeof(st_fdlink) - 1, 0, 0);
        if (rl > 0) {
            st_fdlink[rl] = '\0';
            if (strcmp(st_fdlink, "/sys/fs/selinux/status") != 0) st_fdlink_mismatch = 1;
        }

        if (read((int)sfd, &rs, sizeof(rs)) == (ssize_t)sizeof(rs)) st_rd_ok = 1;

        /* J2: pread64(offset=4) MUST return 16B starting at rs.sequence (catches naive read hooks ignoring *ppos!) */
        if (st_rd_ok) {
            uint32_t pbuf[4] = {0};
            long pr = hb_raw_syscall6(__NR_pread64, sfd, (long)(uintptr_t)pbuf, 16, 4, 0, 0);
            st_pread_ok = (pr == 16 && pbuf[0] == rs.sequence) ? 1 : 0;
        }

        void *p = mmap(NULL, pg, PROT_READ, MAP_SHARED, (int)sfd, 0);
        if (p != MAP_FAILED) {
            memcpy(&ms, p, sizeof(ms));
            st_mm_ok = 1;

            char *sm = NULL;
            if (hb_raw_read_file("/proc/self/smaps", &sm, NULL, NULL) == 0 && sm) {
                char hex_start[32];
                size_t hlen = (size_t)snprintf(hex_start, sizeof(hex_start), "%lx-", (unsigned long)(uintptr_t)p);
                /* Match ONLY at start-of-line so hex_start never matches mid-line substrings! */
                char *hit = NULL;
                char *scan = sm;
                while (scan && *scan) {
                    if (strncmp(scan, hex_start, hlen) == 0) { hit = scan; break; }
                    char *snl = strchr(scan, '\n');
                    scan = snl ? (snl + 1) : NULL;
                }
                if (hit) {
                    char *vf = strstr(hit, "VmFlags:");
                    if (vf) {
                        vf += 8;
                        while (*vf == ' ' || *vf == '\t') vf++;
                        char *nl = strchr(vf, '\n');
                        size_t vl = nl ? (size_t)(nl - vf) : strlen(vf);
                        if (vl >= sizeof(st_vmflags)) vl = sizeof(st_vmflags) - 1;
                        memcpy(st_vmflags, vf, vl);
                        st_vmflags[vl] = '\0';
                        int has_io = (strstr(st_vmflags, "io") != NULL);
                        int has_pf = (strstr(st_vmflags, "pf") != NULL);
                        int has_de = (strstr(st_vmflags, "de") != NULL);
                        int has_dd = (strstr(st_vmflags, "dd") != NULL);
                        int has_mw = (strstr(st_vmflags, "mw") != NULL);
                        st_vmflags_ok = (has_io && has_pf && has_de && has_dd && !has_mw) ? 1 : 0;
                    }
                }
                free(sm);
            }

            if (mprotect(p, pg, PROT_READ | PROT_WRITE) == 0) st_mprot_err = 0;
            else st_mprot_err = errno;

            munmap(p, pg);
        } else {
            st_mm_err = errno;
        }

        void *p_rw = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED, (int)sfd, 0);
        if (p_rw != MAP_FAILED) { st_mm_rw_err = 0; munmap(p_rw, pg); }
        else st_mm_rw_err = errno;

        void *p_off = mmap(NULL, pg, PROT_READ, MAP_SHARED, (int)sfd, (off_t)pg);
        if (p_off != MAP_FAILED) { st_mm_off_err = 0; munmap(p_off, pg); }
        else st_mm_off_err = errno;

        void *p_2pg = mmap(NULL, pg * 2, PROT_READ, MAP_SHARED, (int)sfd, 0);
        if (p_2pg != MAP_FAILED) { st_mm_2pg_err = 0; munmap(p_2pg, pg * 2); }
        else st_mm_2pg_err = errno;

        hb_raw_syscall6(__NR_close, sfd, 0, 0, 0, 0, 0);
    }

    /* 3. Mountinfo summary + J4 lightweight C1/C4 + KSM-T6 RO scope fp + TSY-T2 cgroup/prio inside AppZygote */
    char *mibuf = NULL;
    int mi_lines = -1, ro_lines = 0, dbg_cnt = 0;
    uint32_t ro_hash = 0;
    int az_erofs_anom = 0, az_rename_anom = 0;
    char ro_scope_json[3584] = "{}";
    if (hb_raw_read_file("/proc/self/mountinfo", &mibuf, NULL, NULL) == 0 && mibuf) {
        ro_hash = hb_hash_ro_mountinfo_buf(mibuf, &mi_lines, &ro_lines, &dbg_cnt);
        probe_light_erofs_and_rename(mibuf, &az_erofs_anom, &az_rename_anom);
        hb_collect_ro_scope_fp_json(mibuf, ro_scope_json, sizeof(ro_scope_json));
        free(mibuf);
    }

    int cg_avail = 0, cg_self_err = 0, cg_active_other = 0, cg_prio_vis_other = 0, cg_split_hits = 0;
    char cg_base[64] = "", cg_split_list[256] = "";
    probe_az_cgroup_prio_split(uid, &cg_avail, cg_base, sizeof(cg_base),
                               &cg_self_err, &cg_active_other, &cg_prio_vis_other,
                               &cg_split_hits, cg_split_list, sizeof(cg_split_list));
    int cg_selective = (cg_split_hits > 0 && cg_prio_vis_other > 0) ? 1 : 0;
    int cg_global_blanket = (cg_active_other >= 3 && cg_prio_vis_other == 0 && cg_split_hits == cg_active_other) ? 1 : 0;

    char esc_se_ctx[256], esc_fdlink[320], esc_vmflags[192], esc_cg_list[384];
    hb_json_escape_str(se_ctx, esc_se_ctx, sizeof(esc_se_ctx));
    hb_json_escape_str(st_fdlink, esc_fdlink, sizeof(esc_fdlink));
    hb_json_escape_str(st_vmflags, esc_vmflags, sizeof(esc_vmflags));
    hb_json_escape_str(cg_split_list, esc_cg_list, sizeof(esc_cg_list));

    uint64_t dur = hb_monotonic_us() - t0;
    char *out = (char *)malloc(16384);
    if (out) {
        snprintf(out, 16384,
            "{"
            "\"role\":\"app_zygote\",\"pid\":%d,\"uid\":%d,\"selinuxCtx\":\"%s\",\"durationUs\":%llu,"
            "\"cls\":{\"proc\":%d,\"proc2\":%d,\"cap\":%d,\"file\":%d},"
            "\"ctxOracle\":{\"posRc\":%d,\"negRc\":%d,\"negErr\":%d,"
            "\"unshareLockRc\":%d,\"lsposedFileRc\":%d,\"ksuRc\":%d,\"ksuFileRc\":%d,"
            "\"adbrootRc\":%d,\"magiskRc\":%d,\"magiskFileRc\":%d},"
            "\"accSu\":{\"rc\":%d,\"err\":%d,\"allow\":\"0x%x\",\"flags\":%u,\"seq\":%u},"
            "\"accKsu\":{\"rc\":%d,\"err\":%d,\"allow\":\"0x%x\",\"flags\":%u,\"seq\":%u},"
            "\"accMagisk\":{\"rc\":%d,\"err\":%d,\"allow\":\"0x%x\",\"flags\":%u,\"seq\":%u},"
            "\"accBase\":{\"rc\":%d,\"err\":%d,\"allow\":\"0x%x\",\"flags\":%u,\"seq\":%u},"
            "\"edges\":{\"ssExecmem\":%d,\"zygExecmem\":%d,\"zygChroot\":%d,\"zygNsfsOr\":%d,"
            "\"ssApkExec\":%d,\"artdNosuid\":%d,\"instNosuid\":%d},"
            "\"enfFileErr\":%d,\"enfFileVal\":%d,"
            "\"statusOpenErr\":%d,\"fstatMismatch\":%d,\"fdlinkMismatch\":%d,\"fdlink\":\"%s\","
            "\"stMagicOk\":%d,\"stSize\":%lld,\"stPreadOk\":%d,"
            "\"rdOk\":%d,\"rdSeq\":%u,\"rdEnf\":%u,\"rdPl\":%u,"
            "\"mmOk\":%d,\"mmErr\":%d,\"mmSeq\":%u,\"mmEnf\":%u,\"mmPl\":%u,"
            "\"mmOffErr\":%d,\"mm2PgErr\":%d,\"mmRwErr\":%d,\"mprotErr\":%d,"
            "\"vmFlagsOk\":%d,\"vmFlags\":\"%s\","
            "\"mountinfoLines\":%d,\"roMountLines\":%d,\"roMountHash\":\"0x%08x\","
            "\"nonStdDebugfs\":%d,\"erofsAnom\":%d,\"renameAnom\":%d,"
            "\"cgPrioSplit\":{\"avail\":%s,\"base\":\"%s\",\"selfErr\":%d,\"activeOther\":%d,"
            "\"prioVisibleOther\":%d,\"splitHits\":%d,\"selective\":%s,\"globalBlanket\":%s,\"splitList\":\"%s\"},"
            "\"roScope\":%s"
            "}",
            pid, uid, esc_se_ctx, (unsigned long long)dur,
            cls_proc, cls_proc2, cls_cap, cls_file,
            ctx_pos_rc, ctx_neg_rc, ctx_neg_err,
            ctx_unshare_rc, ctx_lspfile_rc, ctx_ksu_rc, ctx_ksufile_rc,
            ctx_adbroot_rc, ctx_mag_rc, ctx_magfile_rc,
            acc_su_rc, acc_su_err, acc_su_allow, acc_su_flags, acc_su_seq,
            acc_ksu_rc, acc_ksu_err, acc_ksu_allow, acc_ksu_flags, acc_ksu_seq,
            acc_mag_rc, acc_mag_err, acc_mag_allow, acc_mag_flags, acc_mag_seq,
            acc_base_rc, acc_base_err, acc_base_allow, acc_base_flags, acc_base_seq,
            ss_execmem, zyg_execmem, zyg_chroot, zyg_nsfs_or,
            ss_apk_exec, artd_nosuid, inst_nosuid,
            enf_file_err, enf_file_val,
            st_open_err, st_fstat_mismatch, st_fdlink_mismatch, esc_fdlink,
            st_magic_ok, st_size, st_pread_ok,
            st_rd_ok, rs.sequence, rs.enforcing, rs.policyload,
            st_mm_ok, st_mm_err, ms.sequence, ms.enforcing, ms.policyload,
            st_mm_off_err, st_mm_2pg_err, st_mm_rw_err, st_mprot_err,
            st_vmflags_ok, esc_vmflags,
            mi_lines, ro_lines, ro_hash,
            dbg_cnt, az_erofs_anom, az_rename_anom,
            cg_avail ? "true" : "false", cg_base, cg_self_err, cg_active_other,
            cg_prio_vis_other, cg_split_hits,
            cg_selective ? "true" : "false", cg_global_blanket ? "true" : "false",
            esc_cg_list,
            ro_scope_json);
    }
    return out;
}

char *hb_run_isolated_view_json_alloc(void) {
    uint64_t t0 = hb_monotonic_us();
    int pid = (int)getpid();
    int uid = (int)getuid();
    char se_ctx[128] = "";
    char *cbuf = NULL;
    size_t clen = 0;
    if (hb_raw_read_file("/proc/self/attr/current", &cbuf, &clen, NULL) == 0 && cbuf) {
        while (clen > 0 && (cbuf[clen - 1] == '\n' || cbuf[clen - 1] == '\0')) cbuf[--clen] = '\0';
        snprintf(se_ctx, sizeof(se_ctx), "%s", cbuf);
        free(cbuf);
    }

    char *mibuf = NULL;
    int mi_lines = -1, ro_lines = 0, dbg_cnt = 0;
    uint32_t ro_hash = 0;
    int erofs_anom = 0, rename_anom = 0;
    char ro_scope_json[3584] = "{}";
    int ps_avail = 0, ps_tmpfs = 0, ps_checked = 0, ps_present = 0, ps_hits = 0, ps_prio = 0;
    char ps_hit_list[320] = "";
    if (hb_raw_read_file("/proc/self/mountinfo", &mibuf, NULL, NULL) == 0 && mibuf) {
        ro_hash = hb_hash_ro_mountinfo_buf(mibuf, &mi_lines, &ro_lines, &dbg_cnt);
        probe_light_erofs_and_rename(mibuf, &erofs_anom, &rename_anom);
        hb_collect_ro_scope_fp_json(mibuf, ro_scope_json, sizeof(ro_scope_json));
        probe_iso_tosya_profile_split(uid, mibuf, &ps_avail, &ps_tmpfs, &ps_checked,
                                      &ps_present, &ps_hits, &ps_prio, ps_hit_list, sizeof(ps_hit_list));
        free(mibuf);
    }

    char esc_se_ctx[256], esc_ps_hits[512];
    hb_json_escape_str(se_ctx, esc_se_ctx, sizeof(esc_se_ctx));
    hb_json_escape_str(ps_hit_list, esc_ps_hits, sizeof(esc_ps_hits));

    uint64_t dur = hb_monotonic_us() - t0;
    char *out = (char *)malloc(8192);
    if (out) {
        snprintf(out, 8192,
            "{"
            "\"role\":\"isolated_app\",\"pid\":%d,\"uid\":%d,\"selinuxCtx\":\"%s\",\"durationUs\":%llu,"
            "\"mountinfoLines\":%d,\"roMountLines\":%d,\"roMountHash\":\"0x%08x\","
            "\"nonStdDebugfs\":%d,\"erofsAnom\":%d,\"renameAnom\":%d,"
            "\"profileSplit\":{\"avail\":%s,\"curTmpfs\":%d,\"checked\":%d,\"profilePresent\":%d,"
            "\"splitHits\":%d,\"prioHiddenHits\":%d,\"hits\":\"%s\"},"
            "\"roScope\":%s"
            "}",
            pid, uid, esc_se_ctx, (unsigned long long)dur,
            mi_lines, ro_lines, ro_hash, dbg_cnt, erofs_anom, rename_anom,
            ps_avail ? "true" : "false", ps_tmpfs, ps_checked, ps_present,
            ps_hits, ps_prio, esc_ps_hits,
            ro_scope_json);
    }
    return out;
}
