#define _GNU_SOURCE
#include "hb_internal.h"

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <unistd.h>

#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW   0x0004
#endif
#ifndef F_SEAL_WRITE
#define F_SEAL_WRITE  0x0008
#endif

/* ============================================================================
 * Helpers for ELF PHDR / RELRO / .symtab inspection
 * ============================================================================ */
typedef struct {
    char name[256];
    uintptr_t base;
    uintptr_t relro_start;
    uintptr_t relro_end;
    size_t min_load_align;
    int exec_load_segs;
} core_elf_info_t;

typedef struct {
    core_elf_info_t items[12];
    int count;
    size_t page_size;
} core_elf_list_t;

static int collect_core_elFs_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    core_elf_list_t *list = (core_elf_list_t *)data;
    if (!info->dlpi_name || info->dlpi_name[0] != '/') return 0;
    if (!hb_is_preloaded_core_elf(info->dlpi_name)) return 0;
    if (list->count >= 12) return 0;

    core_elf_info_t *it = &list->items[list->count++];
    memset(it, 0, sizeof(*it));
    snprintf(it->name, sizeof(it->name), "%s", info->dlpi_name);
    it->base = (uintptr_t)info->dlpi_addr;
    it->min_load_align = (size_t)-1;

    size_t pg = list->page_size ? list->page_size : 4096;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD) {
            if (ph->p_align > 0 && ph->p_align < it->min_load_align) {
                it->min_load_align = (size_t)ph->p_align;
            }
            if (ph->p_flags & PF_X) it->exec_load_segs++;
        } else if (ph->p_type == PT_GNU_RELRO && ph->p_memsz > 0) {
            /* Bionic protects ONLY full pages [PAGE_START(vaddr), PAGE_START(vaddr + memsz)) as r--p.
             * Never round relro_end UP into the trailing writable .data page! */
            uintptr_t s = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
            uintptr_t e = s + (uintptr_t)ph->p_memsz;
            uintptr_t rs = s & ~(pg - 1);
            uintptr_t re = e & ~(pg - 1);
            if (re > rs) {
                it->relro_start = rs;
                it->relro_end   = re;
            } else {
                it->relro_start = 0;
                it->relro_end   = 0;
            }
        }
    }
    return 0;
}

/* ZN-4: Collect ALL file-backed loaded ELFs with PT_GNU_RELRO for shadow-backup & anonymization audit */
typedef struct {
    uintptr_t min_addr;
    uintptr_t max_addr;
    uintptr_t relro_start;
    uintptr_t relro_end;
    size_t min_load_align;
    char name[192];
} relro_lib_t;

typedef struct {
    relro_lib_t libs[512];
    int count;
    char low_align_names[128][192];
    int low_align_count;
    size_t page_size;
} relro_lib_list_t;

static int collect_all_relro_libs_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    relro_lib_list_t *rl = (relro_lib_list_t *)data;
    if (!info->dlpi_name || info->dlpi_name[0] != '/') return 0;

    uintptr_t min_a = (uintptr_t)-1, max_a = 0;
    uintptr_t rs = 0, re = 0;
    size_t min_al = (size_t)-1;
    size_t pg = rl->page_size ? rl->page_size : 4096;

    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD && ph->p_memsz > 0) {
            if (ph->p_align > 0 && ph->p_align < min_al) min_al = (size_t)ph->p_align;
            uintptr_t s = ((uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr) & ~(pg - 1);
            uintptr_t e = ((uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr + (uintptr_t)ph->p_memsz + pg - 1) & ~(pg - 1);
            if (s < min_a) min_a = s;
            if (e > max_a) max_a = e;
        } else if (ph->p_type == PT_GNU_RELRO && ph->p_memsz > 0) {
            uintptr_t s = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
            uintptr_t e = s + (uintptr_t)ph->p_memsz;
            rs = s & ~(pg - 1);
            re = e & ~(pg - 1);
        }
    }
    if (min_al < pg && rl->low_align_count < 128) {
        snprintf(rl->low_align_names[rl->low_align_count++], 192, "%s", info->dlpi_name);
    }
    if (max_a > min_a && rl->count < 512) {
        relro_lib_t *it = &rl->libs[rl->count++];
        it->min_addr = min_a;
        it->max_addr = max_a;
        it->relro_start = (re > rs && min_al >= pg) ? rs : 0;
        it->relro_end   = (re > rs && min_al >= pg) ? re : 0;
        it->min_load_align = min_al;
        snprintf(it->name, sizeof(it->name), "%s", info->dlpi_name);
    }
    return 0;
}

static int is_low_align_compat_lib(const relro_lib_list_t *rl, const char *path) {
    if (!rl || !path) return 0;
    for (int i = 0; i < rl->low_align_count; i++) {
        if (strcmp(rl->low_align_names[i], path) == 0) return 1;
    }
    return 0;
}

static int is_in_dl_exec_segs(const hb_proc_snap_t *snap, uintptr_t addr) {
    for (int i = 0; i < snap->dl_seg_count; i++) {
        if (addr >= snap->dl_segs[i].start && addr < snap->dl_segs[i].end) return 1;
    }
    return 0;
}

/* ============================================================================
 * [B1] Core ELF smaps 3D Physical Invariant (r-xp Dirty + RELRO CoW + ARMv9 BTI)
 * ============================================================================ */
void hb_probe_b1_smaps_relro_bti(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    if (!snap->smaps_ok) {
        hb_add_finding_ex(rep, "B1", "zygisk_smaps", "zygisk_mem",
                          "smaps CoW 脏页 / PT_GNU_RELRO / ARMv9 BTI 审计",
                          1, 0, 0, HB_ISO_IN_PROC, hb_monotonic_us() - t0,
                          HB_VERDICT_UNAVAILABLE, "Cannot read /proc/self/smaps",
                          "permission denied or unavailable", NULL);
        return;
    }

    core_elf_list_t cores;
    memset(&cores, 0, sizeof(cores));
    cores.page_size = snap->page_size;
    dl_iterate_phdr(collect_core_elFs_cb, &cores);

    relro_lib_list_t *all_relro = (relro_lib_list_t *)calloc(1, sizeof(relro_lib_list_t));
    if (all_relro) {
        all_relro->page_size = snap->page_size;
        dl_iterate_phdr(collect_all_relro_libs_cb, all_relro);
    }

    /* RELRO CoW Private_Dirty invariant only applies to Zygote-forked processes
     * (where linker64 relocated core libs in zygote64 BEFORE fork, so child pages are Shared_Dirty).
     * Standalone execve() CLI binaries relocate libc freshly in-process (Private_Dirty > 0 is normal). */
    int is_zygote_forked = 0;
    for (int c = 0; c < cores.count; c++) {
        if (strstr(cores.items[c].name, "app_process") != NULL ||
            strstr(cores.items[c].name, "libandroid_runtime.so") != NULL) {
            is_zygote_forked = 1;
            break;
        }
    }

    int rx_dirty = 0, rx_shared_dirty = 0, relro_cow = 0, bti_missing = 0;
    int vma_splits = 0, deleted_so = 0;
    int core_rx_cnt[12] = {0};
    char ev[350] = "";

    int check_bti = (snap->has_bti && snap->libc_has_bt);

    for (int i = 0; i < snap->vma_count; i++) {
        const hb_vma_t *v = &snap->vmas[i];

        /* 1. Deleted .so mapped in process */
        if (strstr(v->path, ".so") && strstr(v->path, "(deleted)")) {
            deleted_so++;
            if (ev[0] == '\0') snprintf(ev, sizeof(ev), "deleted .so mapped: %s", v->path);
        }

        /* 2. Any file-backed .so r-xp with Private_Dirty > 0 (exempt 16KB compat low-alignment .so!) */
        if (v->x && v->path[0] == '/' && strstr(v->path, ".so") && v->private_dirty_kb > 0 &&
            !is_low_align_compat_lib(all_relro, v->path)) {
            rx_dirty++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "r-xp Private_Dirty=%ldkB on %s", v->private_dirty_kb, v->path);
            }
        }

        /* 3. Strict 6 Zygote-preloaded core ELF invariants */
        for (int c = 0; c < cores.count; c++) {
            const core_elf_info_t *ce = &cores.items[c];
            if (strcmp(v->path, ce->name) != 0) continue;

            /* Skip 16KB compat-mode legacy libraries whose p_align < g_pg */
            if (ce->min_load_align < snap->page_size) continue;

            if (v->x) {
                core_rx_cnt[c]++;
                /* Core r-xp must NEVER have Private_Dirty, Shared_Dirty, or Anonymous pages! */
                if (v->private_dirty_kb > 0 || v->shared_dirty_kb > 0 || v->anon_kb > 0) {
                    if (v->private_dirty_kb > 0) rx_dirty++;
                    else rx_shared_dirty++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "core r-xp dirty(pd=%ld sd=%ld anon=%ld kB) on %s",
                                 v->private_dirty_kb, v->shared_dirty_kb, v->anon_kb, ce->name);
                    }
                }
                /* ARMv9 BTI check: only when CPU has BTI, libc has bt, AND on-disk PT_NOTE declares BTI */
                if (check_bti && !v->has_bt) {
                    int disk_bti = hb_elf_has_bti_note(ce->name);
                    if (disk_bti == 1) {
                        bti_missing++;
                        if (ev[0] == '\0') {
                            snprintf(ev, sizeof(ev), "ARMv9 BTI scar: disk PT_NOTE=BTI yet VmFlags lacks 'bt' on %s",
                                     ce->name);
                        }
                    }
                }
            } else if (is_zygote_forked && v->r && !v->w && !v->x && ce->relro_end > ce->relro_start) {
                /* Exact PT_GNU_RELRO interval CoW Private_Dirty deadlock check */
                if (v->start < ce->relro_end && v->end > ce->relro_start && v->private_dirty_kb > 0) {
                    relro_cow++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "core PT_GNU_RELRO CoW Private_Dirty=%ldkB on %s (0x%lx-0x%lx)",
                                 v->private_dirty_kb, ce->name, (unsigned long)v->start, (unsigned long)v->end);
                    }
                }
            }
        }
    }

    for (int c = 0; c < cores.count; c++) {
        if (cores.items[c].exec_load_segs > 0 && core_rx_cnt[c] > cores.items[c].exec_load_segs) {
            vma_splits++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "core r-xp VMA split on %s (vmas=%d expected=%d)",
                         cores.items[c].name, core_rx_cnt[c], cores.items[c].exec_load_segs);
            }
        }
    }

    /* ZN-4: PT_GNU_RELRO anonymization + orphan PROT_NONE (---p) same-inode shadow backup VMA (ZN 0x8a360) */
    int relro_anon = 0, relro_shadow = 0;
    if (all_relro) {
        for (int k = 0; k < all_relro->count; k++) {
            const relro_lib_t *rl = &all_relro->libs[k];
            if (rl->relro_end <= rl->relro_start) continue;
            /* Find this library's backing (dev, inode) from its executable segment */
            unsigned int l_maj = 0, l_min = 0;
            uint64_t l_ino = 0;
            for (int vi = 0; vi < snap->vma_count; vi++) {
                const hb_vma_t *v = &snap->vmas[vi];
                if (v->start >= rl->min_addr && v->end <= rl->max_addr && v->x && v->inode != 0) {
                    l_maj = v->dev_major; l_min = v->dev_minor; l_ino = v->inode;
                    break;
                }
            }
            /* Check A: PT_GNU_RELRO covering VMA turned writable (rw-p) or anonymous (dev=0:0, ino=0) */
            const hb_vma_t *rv = hb_find_vma(snap, rl->relro_start, 0);
            if (rv && l_ino != 0) {
                int anon_or_rw = (rv->w != 0) || (rv->dev_major == 0 && rv->dev_minor == 0 && rv->inode == 0);
                /* Only check full RELRO pages strictly below relro_end (never the partial trailing data page) */
                if (anon_or_rw && rv->end <= rl->relro_end) {
                    relro_anon++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "ZN-4 PT_GNU_RELRO anonymized/rw on %s (0x%lx %c%c%c%c ino=%llu)",
                                 rl->name, (unsigned long)rv->start,
                                 rv->r ? 'r' : '-', rv->w ? 'w' : '-', rv->x ? 'x' : '-', rv->s ? 's' : 'p',
                                 (unsigned long long)rv->inode);
                    }
                }
            }
            /* Check B: Orphan ---p (PROT_NONE) VMA with identical file inode OUTSIDE ALL loaded libs' envelopes
             * (prevents multi-namespace same-inode .so inter-segment PROT_NONE gap FP!) */
            if (l_ino != 0) {
                for (int vi = 0; vi < snap->vma_count; vi++) {
                    const hb_vma_t *v = &snap->vmas[vi];
                    if (!v->r && !v->w && !v->x &&
                        v->dev_major == l_maj && v->dev_minor == l_min && v->inode == l_ino &&
                        (v->end <= rl->min_addr || v->start >= rl->max_addr)) {
                        int in_any_lib = 0;
                        for (int m = 0; m < all_relro->count; m++) {
                            if (v->start >= all_relro->libs[m].min_addr && v->end <= all_relro->libs[m].max_addr) {
                                in_any_lib = 1;
                                break;
                            }
                        }
                        if (in_any_lib) continue;
                        relro_shadow++;
                        if (ev[0] == '\0') {
                            snprintf(ev, sizeof(ev), "ZN-4 orphan ---p shadow backup of %s at 0x%lx (ino=%llu)",
                                     rl->name, (unsigned long)v->start, (unsigned long long)l_ino);
                        }
                        break;
                    }
                }
            }
        }
        free(all_relro);
    }

    rep->smaps_rx_dirty_hits    = rx_dirty + rx_shared_dirty;
    rep->smaps_relro_cow_hits   = relro_cow + relro_anon + relro_shadow;
    rep->smaps_bti_missing_hits = bti_missing;
    rep->smaps_vma_split_hits   = vma_splits;

    char raw[640] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"coreElfs\":%d,\"pageSize\":%zu,\"btiCheckActive\":%s,\"libcHasBt\":%s,"
                 "\"rxPrivDirty\":%d,\"rxSharedDirty\":%d,\"relroCow\":%d,"
                 "\"relroAnon\":%d,\"relroShadow\":%d,\"btiMissing\":%d,"
                 "\"vmaSplits\":%d,\"deletedSo\":%d}",
                 cores.count, snap->page_size, check_bti ? "true" : "false",
                 snap->libc_has_bt ? "true" : "false",
                 rx_dirty, rx_shared_dirty, relro_cow,
                 relro_anon, relro_shadow, bti_missing, vma_splits, deleted_so);
    }

    int hard = rx_dirty + rx_shared_dirty + relro_cow + relro_anon + relro_shadow + bti_missing + vma_splits + deleted_so;
    uint64_t dur = hb_monotonic_us() - t0;
    if (hard > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Core smaps invariant break: rx_dirty=%d relro(cow=%d,anon=%d,shd=%d) bti=%d splits=%d del=%d",
                 rx_dirty + rx_shared_dirty, relro_cow, relro_anon, relro_shadow, bti_missing, vma_splits, deleted_so);
        hb_add_finding_ex(rep, "B1", "zygisk_smaps", "zygisk_mem",
                          "smaps CoW 脏页 / PT_GNU_RELRO / ARMv9 BTI 审计",
                          1, 65, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED, sum, ev,
                          raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "%d preloaded core ELFs clean (0 RELRO CoW, 0 .text dirty, BTI=%s, 0 splits)",
                 cores.count, check_bti ? "verified" : "n/a");
        hb_add_finding_ex(rep, "B1", "zygisk_smaps", "zygisk_mem",
                          "smaps CoW 脏页 / PT_GNU_RELRO / ARMv9 BTI 审计",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "all 6 Zygote-preloaded ELF PT_GNU_RELRO & r-xp segments intact",
                          raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [B3] Bionic [anon:atexit handlers] Pointer Legality + _ZL7g_array Invariant
 * ============================================================================ */
typedef struct {
    uintptr_t fn;
    uintptr_t arg;
    uintptr_t dso;
} hb_atexit_entry_t;

typedef struct {
    uintptr_t start;
    uintptr_t end;
} dl_load_range_t;

typedef struct {
    dl_load_range_t *ranges;
    int count;
    int cap;
    size_t page_size;
} dl_load_list_t;

static int collect_all_load_ranges_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    dl_load_list_t *ll = (dl_load_list_t *)data;
    size_t pg = ll->page_size ? ll->page_size : 4096;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
        if (ll->count >= ll->cap) {
            int ncap = ll->cap ? ll->cap * 2 : 512;
            if (ncap > 8192) break;
            dl_load_range_t *nr = (dl_load_range_t *)realloc(ll->ranges, (size_t)ncap * sizeof(*nr));
            if (!nr) break;
            ll->ranges = nr;
            ll->cap = ncap;
        }
        uintptr_t s = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
        uintptr_t e = s + (uintptr_t)ph->p_memsz;
        ll->ranges[ll->count].start = s & ~(pg - 1);
        ll->ranges[ll->count].end   = (e + pg - 1) & ~(pg - 1);
        ll->count++;
    }
    return 0;
}

static int is_in_dl_load_ranges(const dl_load_list_t *ll, uintptr_t addr) {
    for (int i = 0; i < ll->count; i++) {
        if (addr >= ll->ranges[i].start && addr < ll->ranges[i].end) return 1;
    }
    return 0;
}

/* Resolves monolithic _ZL7g_array OR Clang LTO-split _ZL7g_array.0 .. _ZL7g_array.4 */
typedef struct {
    int found_mono;
    uintptr_t mono_addr;
    int found_split_mask;
    uintptr_t split_addr[5];
} garray_syms_t;

static int find_libc_garray_syms(const char *libc_path, uintptr_t libc_base, garray_syms_t *out) {
    memset(out, 0, sizeof(*out));
    long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)libc_path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat((int)fd, &st) != 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
        return -1;
    }

    uint8_t *base = (uint8_t *)mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, (int)fd, 0);
    hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
    if (base == MAP_FAILED) return -1;

    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)base;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) == 0 &&
        eh->e_shoff > 0 && eh->e_shnum > 0 && eh->e_shnum < 256 &&
        eh->e_shoff + (uint64_t)eh->e_shnum * eh->e_shentsize <= (uint64_t)st.st_size) {
        const Elf64_Shdr *shdrs = (const Elf64_Shdr *)(base + eh->e_shoff);
        for (int i = 0; i < eh->e_shnum; i++) {
            if (shdrs[i].sh_type != SHT_SYMTAB) continue;
            if (shdrs[i].sh_link >= eh->e_shnum) continue;
            const Elf64_Shdr *str_sh = &shdrs[shdrs[i].sh_link];
            if (shdrs[i].sh_offset + shdrs[i].sh_size > (uint64_t)st.st_size) continue;
            if (str_sh->sh_offset + str_sh->sh_size > (uint64_t)st.st_size) continue;

            const Elf64_Sym *syms = (const Elf64_Sym *)(base + shdrs[i].sh_offset);
            size_t nsyms = shdrs[i].sh_size / sizeof(Elf64_Sym);
            const char *strs = (const char *)(base + str_sh->sh_offset);
            size_t strsz = str_sh->sh_size;

            for (size_t j = 0; j < nsyms; j++) {
                if (syms[j].st_name >= strsz || syms[j].st_value == 0) continue;
                const char *nm = strs + syms[j].st_name;
                if (strcmp(nm, "_ZL7g_array") == 0) {
                    out->found_mono = 1;
                    out->mono_addr = libc_base + (uintptr_t)syms[j].st_value;
                } else if (strncmp(nm, "_ZL7g_array.", 12) == 0 && nm[12] >= '0' && nm[12] <= '4' && nm[13] == '\0') {
                    int idx = nm[12] - '0';
                    out->found_split_mask |= (1 << idx);
                    out->split_addr[idx] = libc_base + (uintptr_t)syms[j].st_value;
                }
            }
            break;
        }
    }

    munmap(base, (size_t)st.st_size);
    return (out->found_mono || out->found_split_mask == 0x1f) ? 0 : -1;
}

typedef struct {
    char path[256];
    uintptr_t base;
} libc_loc_t;

static int find_libc_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    libc_loc_t *loc = (libc_loc_t *)data;
    if (info->dlpi_name && strstr(info->dlpi_name, "/libc.so") != NULL) {
        snprintf(loc->path, sizeof(loc->path), "%s", info->dlpi_name);
        loc->base = (uintptr_t)info->dlpi_addr;
        return 1;
    }
    return 0;
}

void hb_probe_b3_atexit_audit(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    dl_load_list_t all_loads;
    memset(&all_loads, 0, sizeof(all_loads));
    all_loads.page_size = snap->page_size;
    dl_iterate_phdr(collect_all_load_ranges_cb, &all_loads);

    /* Collect all [anon:atexit handlers] VMAs (Bionic may have 1 or 2 segments) */
    int atexit_vmas = 0, entries_checked = 0, bad_fn = 0, bad_dso = 0;
    int garray_verified = 0, garray_algebra_hit = 0;
    uint64_t ga_size = 0, ga_ext = 0, ga_cap = 0, ga_tot = 0;
    uintptr_t primary_vma_start = 0, primary_vma_end = 0;
    char ev[350] = "";

    for (int i = 0; i < snap->vma_count; i++) {
        const hb_vma_t *v = &snap->vmas[i];
        if (strcmp(v->path, "[anon:atexit handlers]") != 0) continue;
        if (!v->r || v->end <= v->start) continue;
        atexit_vmas++;
        if (primary_vma_start == 0 || (v->end - v->start) > (primary_vma_end - primary_vma_start)) {
            primary_vma_start = v->start;
            primary_vma_end = v->end;
        }

        size_t len = (size_t)(v->end - v->start);
        if (len > 2 * 1024 * 1024) len = 2 * 1024 * 1024;
        /* Read [anon:atexit handlers] in safe chunks so concurrent Bionic mremap growth never SIGSEGVs */
        hb_atexit_entry_t chunk_arr[170]; /* ~4080 bytes */
        size_t off_b = 0;
        size_t s_global = 0;
        while (off_b + sizeof(hb_atexit_entry_t) <= len) {
            size_t want_slots = (len - off_b) / sizeof(hb_atexit_entry_t);
            if (want_slots > 170) want_slots = 170;
            size_t want_bytes = want_slots * sizeof(hb_atexit_entry_t);
            if (hb_safe_copy_from_self((const void *)(v->start + off_b), chunk_arr, want_bytes) != 0) {
                break;
            }
            for (size_t s = 0; s < want_slots; s++, s_global++) {
                uintptr_t raw_fn = chunk_arr[s].fn;
                if (raw_fn == 0) continue;
                entries_checked++;

                uintptr_t fn = hb_strip_code_ptr(raw_fn);
                const hb_vma_t *fv = hb_find_vma(snap, fn, 1);
                int fn_ok = (fv && fv->x && fv->path[0] == '/' &&
                             strncmp(fv->path, "/memfd:", 7) != 0 &&
                             strstr(fv->path, "(deleted)") == NULL &&
                             is_in_dl_exec_segs(snap, fn));
                if (!fn_ok) {
                    bad_fn++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "atexit[%zu].fn=0x%lx -> %s (not in registered file-backed .so)",
                                 s_global, (unsigned long)fn, (fv && fv->path[0]) ? fv->path : "<anon/unmapped>");
                    }
                }

                if (chunk_arr[s].dso != 0) {
                    uintptr_t dso = hb_strip_data_ptr(chunk_arr[s].dso);
                    const hb_vma_t *dv = hb_find_vma(snap, dso, 0);
                    /* __dso_handle legally resides in a registered ELF's PT_LOAD data or [anon:.bss] segment! */
                    int dso_ok = (dv && dv->r &&
                                  strncmp(dv->path, "/memfd:", 7) != 0 &&
                                  strstr(dv->path, "(deleted)") == NULL &&
                                  is_in_dl_load_ranges(&all_loads, dso));
                    if (!dso_ok) {
                        bad_dso++;
                        if (ev[0] == '\0') {
                            snprintf(ev, sizeof(ev), "atexit[%zu].dso=0x%lx -> %s (outside registered PT_LOAD)",
                                     s_global, (unsigned long)dso, (dv && dv->path[0]) ? dv->path : "<anon/unmapped>");
                        }
                    }
                }
            }
            off_b += want_bytes;
        }
    }

    free(all_loads.ranges);

    /* Optional _ZL7g_array (monolithic OR LTO-split .0..4) algebraic invariant */
    if (primary_vma_start != 0) {
        libc_loc_t loc;
        memset(&loc, 0, sizeof(loc));
        dl_iterate_phdr(find_libc_cb, &loc);
        garray_syms_t gsyms;
        if (loc.path[0] && find_libc_garray_syms(loc.path, loc.base, &gsyms) == 0) {
            uint64_t q[5] = {0};
            int q_ready = 0;
            if (gsyms.found_mono && hb_is_range_readable(snap, gsyms.mono_addr, 5 * sizeof(uint64_t))) {
                if (hb_safe_copy_from_self((const void *)gsyms.mono_addr, q, sizeof(q)) == 0) q_ready = 1;
            } else if (gsyms.found_split_mask == 0x1f) {
                int all_rd = 1;
                for (int k = 0; k < 5; k++) {
                    if (!hb_is_range_readable(snap, gsyms.split_addr[k], sizeof(uint64_t)) ||
                        hb_safe_copy_from_self((const void *)gsyms.split_addr[k], &q[k], sizeof(uint64_t)) != 0) {
                        all_rd = 0; break;
                    }
                }
                q_ready = all_rd;
            }

            if (q_ready) {
                uintptr_t aptr = hb_strip_data_ptr((uintptr_t)q[0]);
                int ptr_matches = 0;
                size_t matched_vma_len = 0;
                for (int i = 0; i < snap->vma_count; i++) {
                    if (strcmp(snap->vmas[i].path, "[anon:atexit handlers]") == 0 &&
                        snap->vmas[i].start == aptr) {
                        ptr_matches = 1;
                        matched_vma_len = (size_t)(snap->vmas[i].end - snap->vmas[i].start);
                        break;
                    }
                }
                if (ptr_matches && matched_vma_len >= sizeof(hb_atexit_entry_t)) {
                    uint64_t max_slots = matched_vma_len / sizeof(hb_atexit_entry_t);
                    if (q[1] <= q[3] && q[3] > 0 && q[3] <= max_slots && q[2] <= q[3] && q[4] >= q[1]) {
                        garray_verified = 1;
                        ga_size = q[1]; ga_ext = q[2]; ga_cap = q[3]; ga_tot = q[4];
                    } else if (q[1] <= q[2] && q[2] > 0 && q[2] <= max_slots && q[3] <= q[2] && q[4] >= q[1]) {
                        garray_verified = 1;
                        ga_size = q[1]; ga_cap = q[2]; ga_ext = q[3]; ga_tot = q[4];
                    }
                }
                if (garray_verified) {
                    /* Guard against legitimate dlclose() compaction: recompact() only runs when
                     * expanding capacity; if ga_tot <= ga_cap, compaction could never have run legitimately. */
                    uint64_t slots_per_page = snap->page_size / sizeof(hb_atexit_entry_t);
                    if (ga_tot > ga_size && ga_tot <= ga_cap && ga_ext == 0 &&
                        (ga_tot - ga_size) < slots_per_page) {
                        garray_algebra_hit = 1;
                        if (ev[0] == '\0') {
                            snprintf(ev, sizeof(ev),
                                     "AtexitArray scrubbed: total_appends=%llu > size=%llu (diff=%llu < page_slots=%llu) with extracted=0",
                                     (unsigned long long)ga_tot, (unsigned long long)ga_size,
                                     (unsigned long long)(ga_tot - ga_size),
                                     (unsigned long long)slots_per_page);
                        }
                    }
                }
            }
        }
    }

    rep->atexit_anomaly_hits = bad_fn + bad_dso + garray_algebra_hit;

    char raw[512] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"atexitVmas\":%d,\"entriesChecked\":%d,\"badFn\":%d,\"badDso\":%d,"
                 "\"gArrayVerified\":%s,\"size\":%llu,\"extracted\":%llu,\"capacity\":%llu,"
                 "\"totalAppends\":%llu,\"slotsPerPage\":%zu,\"algebraHit\":%d}",
                 atexit_vmas, entries_checked, bad_fn, bad_dso,
                 garray_verified ? "true" : "false",
                 (unsigned long long)ga_size, (unsigned long long)ga_ext,
                 (unsigned long long)ga_cap, (unsigned long long)ga_tot,
                 snap->page_size / sizeof(hb_atexit_entry_t), garray_algebra_hit);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (atexit_vmas == 0) {
        hb_add_finding_ex(rep, "B3", "zygisk_atexit", "zygisk_mem",
                          "Bionic atexit 回调表合法性与重压实代数审计",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "No [anon:atexit handlers] VMA found in process",
                          "gracefully skipped (possible ROM/version difference)",
                          raw[0] ? raw : NULL);
    } else if (bad_fn > 0 || bad_dso > 0 || garray_algebra_hit > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Bionic atexit anomaly: bad_fn=%d bad_dso=%d scrub_algebra=%d (%d entries checked)",
                 bad_fn, bad_dso, garray_algebra_hit, entries_checked);
        hb_add_finding_ex(rep, "B3", "zygisk_atexit", "zygisk_mem",
                          "Bionic atexit 回调表合法性与重压实代数审计",
                          1, 65, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED, sum, ev,
                          raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "%d atexit callbacks verified in registered .so (g_array=%s)",
                 entries_checked, garray_verified ? "consistent" : "fallback-scan");
        hb_add_finding_ex(rep, "B3", "zygisk_atexit", "zygisk_mem",
                          "Bionic atexit 回调表合法性与重压实代数审计",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "all non-null fn/dso resolve inside registered file-backed ELFs",
                          raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [B4] VMA <-> dl_iterate_phdr 3-Way Closed Loop + Anti-Spoof JIT + Anon ELF
 * ============================================================================ */
static int is_legit_file_exec_non_so(const char *path) {
    if (!path || path[0] != '/') return 0;
    if (strstr(path, "(deleted)") != NULL) return 0;
    if (strncmp(path, "/memfd:", 7) == 0) return 0;
    if (strstr(path, "/data/adb") != NULL || strstr(path, "/data/local/tmp") != NULL) return 0;
    /* ART oat/odex/vdex/apk/art executable artifacts & system binaries */
    if (strstr(path, ".odex") || strstr(path, ".oat") || strstr(path, ".vdex") ||
        strstr(path, ".apk") || strstr(path, ".dex") || strstr(path, "/bin/")) {
        return 1;
    }
    return 0;
}

void hb_probe_b4_vma_closed_loop(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    int anon_elf_hits = 0;       /* Confirmed ARM64 \x7fELF header in anon/unnamed VMA */
    int anon_topo_hits = 0;      /* Wiped-header anonymous ELF 3-seg topology (r-xp + r--p dirty + rw-p) */
    int dl_anon_backing = 0;     /* dl_iterate_phdr module backed by dev=00:00 ino=0 */
    int dl_phantom_hits = 0;     /* ZN-5: dlpi_name == "/jit-cache" or non-existent disk path */
    int zn_alloc_hits = 0;       /* ZN-3: [anon:zn_tls_alloc]/[anon:zn_alloc_*] or unnamed "LMA\x01" page */
    int lsp_mlock_tramp = 0;     /* LSP-A2a: unregistered 1-page .so r-xp Private_Dirty + mlock (VmFlags: lo) */
    int lsp_fault_trap = 0;      /* LSP-A2b: unnamed 4*page_size ---p VMA with Private_Dirty >= 2*page_size */
    int unknown_exec_hard = 0;   /* Unregistered exec VMA (hard when no GPU/WebView) */
    int unknown_exec_soft = 0;   /* Unregistered exec VMA when GPU/WebView loaded */
    int rwx_hits = 0;
    size_t pg = snap->page_size ? snap->page_size : 4096;
    char ev[350] = "";

    /* Closed Loop A: Audit every VMA for ARM64 \x7fELF, ZN-3 allocators, LSP-A2 traps/trampolines, and exec VMAs */
    for (int i = 0; i < snap->vma_count; i++) {
        const hb_vma_t *v = &snap->vmas[i];
        size_t vlen = (v->end > v->start) ? (size_t)(v->end - v->start) : 0;

        /* ZN-3a: Exact ZNAllocator / zn_tls_alloc VMA names (zn_tls_alloc ignores anonymous flag!) */
        if (strcmp(v->path, "[anon:zn_tls_alloc]") == 0 ||
            strcmp(v->path, "[anon:zn_alloc_small_objects]") == 0 ||
            strcmp(v->path, "[anon:zn_alloc_lob]") == 0) {
            zn_alloc_hits++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "ZN-3 allocator VMA %s at 0x%lx (%ldkB)",
                         v->path, (unsigned long)v->start, v->size_kb);
            }
        }

        /* ZN-3b: Unnamed rw-p ZNAllocator page with "LMA\x01" (0x01414d4c) structural invariant (TOCTOU/MTE safe) */
        if (v->path[0] == '\0' && v->r && v->w && !v->x && !v->s &&
            vlen >= pg && vlen <= 256 * 1024 && (vlen % pg) == 0) {
            unsigned char mc = 0;
            uint8_t hdr24[24];
            if (mincore((void *)v->start, pg, &mc) == 0 && (mc & 1) &&
                hb_safe_copy_from_self((const void *)v->start, hdr24, sizeof(hdr24)) == 0) {
                uint32_t magic = 0, w1 = 0;
                memcpy(&magic, hdr24, 4);
                memcpy(&w1, hdr24 + 4, 4);
                if (magic == 0x01414d4cU) {
                    int matched_zn = 0;
                    if (vlen == pg) {
                        /* Small object page: power-of-2 block size in [16..pg/2] + valid next pointer */
                        if (w1 >= 16u && w1 <= (uint32_t)(pg / 2) && (w1 & (w1 - 1u)) == 0) {
                            uintptr_t nxt = 0;
                            memcpy(&nxt, hdr24 + 16, sizeof(nxt));
                            if (nxt == 0) {
                                matched_zn = 1;
                            } else {
                                const hb_vma_t *nv = hb_find_vma(snap, nxt, 0);
                                uint32_t nmagic = 0;
                                if (nv && nv->path[0] == '\0' && nv->r && nv->w && !nv->x &&
                                    hb_safe_copy_from_self((const void *)nxt, &nmagic, sizeof(nmagic)) == 0 &&
                                    nmagic == 0x01414d4cU) {
                                    matched_zn = 1;
                                }
                            }
                        }
                    } else if (w1 == 0x0000006fU) { /* LOB page: "LMA\x01o\0\0\0" + exact VMA length */
                        uint64_t lob_sz = 0;
                        memcpy(&lob_sz, hdr24 + 8, sizeof(lob_sz));
                        if (lob_sz == (uint64_t)vlen) matched_zn = 1;
                    }
                    if (matched_zn) {
                        zn_alloc_hits++;
                        if (ev[0] == '\0') {
                            snprintf(ev, sizeof(ev), "ZN-3 unnamed LMA_01 ZNAllocator page at 0x%lx (%zu B)",
                                     (unsigned long)v->start, vlen);
                        }
                    }
                }
            }
        }

        /* LSP-A2b: LSPlant v2.2.3 4*page_size unnamed ---p fault trap VMA with Private_Dirty >= 2*page_size */
        if (v->path[0] == '\0' && !v->r && !v->w && !v->x && !v->s &&
            vlen == 4 * pg && v->private_dirty_kb * 1024L >= (long)(2 * pg)) {
            lsp_fault_trap++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "LSP-A2b 4-page dirty ---p fault trap at 0x%lx (pd=%ldkB, pg=%zu)",
                         (unsigned long)v->start, v->private_dirty_kb, pg);
            }
        }

        /* 1. Hidden in-memory ARM64 ELF header scan (mincore + safe copy: zero RSS bloat, zero TOCTOU/MTE SIGSEGV) */
        if (v->r && vlen >= sizeof(Elf64_Ehdr)) {
            int is_unnamed = (v->path[0] == '\0');
            int is_anon_x  = (v->x && (strncmp(v->path, "[anon:", 6) == 0 ||
                                       strncmp(v->path, "[anon_shmem:", 12) == 0 ||
                                       strncmp(v->path, "/memfd:", 7) == 0));
            if ((is_unnamed || is_anon_x) && v->start != snap->auxv.at_sysinfo_ehdr) {
                unsigned char mc = 0;
                Elf64_Ehdr eh;
                if (mincore((void *)v->start, pg, &mc) == 0 && (mc & 1) &&
                    hb_safe_copy_from_self((const void *)v->start, &eh, sizeof(eh)) == 0 &&
                    eh.e_ident[0] == 0x7f && eh.e_ident[1] == 'E' &&
                    eh.e_ident[2] == 'L' && eh.e_ident[3] == 'F' &&
                    eh.e_ident[EI_CLASS] == ELFCLASS64 && eh.e_machine == EM_AARCH64) {
                    anon_elf_hits++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "ARM64 ELF in anon VMA 0x%lx (%ldkB %c%c%c%c) %s",
                                 (unsigned long)v->start, v->size_kb,
                                 v->r ? 'r' : '-', v->w ? 'w' : '-', v->x ? 'x' : '-', v->s ? 's' : 'p',
                                 v->path[0] ? v->path : "<unnamed>");
                    }
                }
            }
        }

        if (!v->x) continue;
        if (strcmp(v->path, "[vdso]") == 0 || v->start == snap->auxv.at_sysinfo_ehdr) continue;
        if (hb_is_verified_art_jit(snap, v)) continue;
        if (is_in_dl_exec_segs(snap, v->start)) continue;
        if (is_legit_file_exec_non_so(v->path)) continue;

        /* LSP-A2a: Disguised unloaded /system/lib64/lib*.so 1-page r-xp + Private_Dirty + mlock(lo) trampoline!
         * NEVER downgraded by has_gpu_or_webview! */
        if ((strncmp(v->path, "/system/lib64/lib", 17) == 0 ||
             strncmp(v->path, "/system_ext/lib64/lib", 21) == 0) &&
            strstr(v->path, ".so") != NULL &&
            vlen == pg &&
            v->private_dirty_kb * 1024L >= (long)pg &&
            (v->locked_kb * 1024L >= (long)pg || v->has_lo)) {
            lsp_mlock_tramp++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "LSP-A2a disguised unloaded .so mlock trampoline %s at 0x%lx (pd=%ldkB lo=%ldkB)",
                         v->path, (unsigned long)v->start, v->private_dirty_kb, v->locked_kb);
            }
            continue;
        }

        /* Unregistered executable VMA! Check if it has wiped-header anonymous ELF 3-segment topology:
         * [anon r-xp] adjacent (<= 64KB) to [anon r--p (RELRO, Private_Dirty > 0)] + [anon rw-p] */
        int is_anon_vma = (v->path[0] == '\0' || strncmp(v->path, "[anon:", 6) == 0 ||
                           strncmp(v->path, "[anon_shmem:", 12) == 0 ||
                           strncmp(v->path, "/memfd:", 7) == 0);
        int has_adj_relro = 0, has_adj_rw = 0;
        if (is_anon_vma) {
            for (int j = (i > 3 ? i - 3 : 0); j < snap->vma_count && j <= i + 3; j++) {
                if (j == i) continue;
                const hb_vma_t *n = &snap->vmas[j];
                uintptr_t gap = (n->start >= v->end) ? (n->start - v->end)
                                : (v->start >= n->end ? (v->start - n->end) : 0);
                if (gap > 65536) continue;
                int n_anon = (n->path[0] == '\0' || strncmp(n->path, "[anon:", 6) == 0 ||
                              strncmp(n->path, "/memfd:", 7) == 0);
                if (!n_anon) continue;
                if (n->r && !n->w && !n->x && n->private_dirty_kb > 0) has_adj_relro = 1;
                if (n->r && n->w && !n->x) has_adj_rw = 1;
            }
        }

        if (has_adj_relro && has_adj_rw) {
            anon_topo_hits++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "wiped-ELF anon 3-seg topology (r-xp+RELRO+rw-p) at 0x%lx (%ldkB) %s",
                         (unsigned long)v->start, v->size_kb, v->path[0] ? v->path : "<unnamed>");
            }
        } else if (v->w) {
            rwx_hits++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "non-JIT RWX VMA at 0x%lx (%ldkB) %s",
                         (unsigned long)v->start, v->size_kb, v->path[0] ? v->path : "<unnamed>");
            }
        } else if (!snap->has_gpu_or_webview) {
            unknown_exec_hard++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "unregistered exec VMA at 0x%lx (%ldkB %c%c%c%c) %s",
                         (unsigned long)v->start, v->size_kb,
                         v->r ? 'r' : '-', v->w ? 'w' : '-', v->x ? 'x' : '-', v->s ? 's' : 'p',
                         v->path[0] ? v->path : "<unnamed>");
            }
        } else {
            unknown_exec_soft++;
        }
    }

    /* Closed Loop B: Registered dl_iterate_phdr module backed by anon VMA OR ZN-5 phantom path ("/jit-cache") */
    for (int i = 0; i < snap->dl_seg_count; i++) {
        const hb_dl_exec_seg_t *seg = &snap->dl_segs[i];
        if (seg->base == snap->auxv.at_sysinfo_ehdr) continue;
        if (strstr(seg->name, "vdso") != NULL) continue;
        if (strcmp(seg->name, "/jit-cache") == 0) {
            dl_phantom_hits++;
            if (ev[0] == '\0') snprintf(ev, sizeof(ev), "ZN-5 dl_iterate_phdr spoofed name '/jit-cache'");
        } else if (seg->name[0] == '/' && strstr(seg->name, "!/") == NULL) {
            long acc = hb_raw_syscall6(__NR_faccessat, AT_FDCWD, (long)(uintptr_t)seg->name, F_OK, 0, 0, 0);
            if (acc == -ENOENT) {
                dl_phantom_hits++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev), "ZN-5 dl_iterate_phdr phantom path '%s' (ENOENT on disk)", seg->name);
                }
            }
        }
        const hb_vma_t *v = hb_find_vma(snap, seg->start, 1);
        if (v && v->dev_major == 0 && v->dev_minor == 0 && v->inode == 0 &&
            strcmp(v->path, "[vdso]") != 0) {
            dl_anon_backing++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "dl_iterate_phdr module '%s' backed by anon VMA (00:00 ino=0)",
                         seg->name[0] ? seg->name : "<unnamed>");
            }
        }
    }

    rep->smaps_anon_exec_hits = anon_elf_hits + anon_topo_hits + dl_anon_backing + dl_phantom_hits +
                                zn_alloc_hits + lsp_mlock_tramp + lsp_fault_trap + unknown_exec_hard + rwx_hits;

    char raw[640] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"vmaCount\":%d,\"dlExecSegs\":%d,\"hasGpuOrWebview\":%s,"
                 "\"anonElfHits\":%d,\"anon3SegTopoHits\":%d,\"dlAnonBacking\":%d,\"dlPhantomHits\":%d,"
                 "\"znAllocHits\":%d,\"lspMlockTramp\":%d,\"lspFaultTrap\":%d,"
                 "\"unknownExecHard\":%d,\"unknownExecSoft\":%d,\"rwxHits\":%d}",
                 snap->vma_count, snap->dl_seg_count, snap->has_gpu_or_webview ? "true" : "false",
                 anon_elf_hits, anon_topo_hits, dl_anon_backing, dl_phantom_hits,
                 zn_alloc_hits, lsp_mlock_tramp, lsp_fault_trap,
                 unknown_exec_hard, unknown_exec_soft, rwx_hits);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    int hard = anon_elf_hits + anon_topo_hits + dl_anon_backing + dl_phantom_hits +
               zn_alloc_hits + lsp_mlock_tramp + lsp_fault_trap + unknown_exec_hard +
               (!snap->has_gpu_or_webview ? rwx_hits : 0);
    if (hard > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "VMA/linker break: elf=%d topo=%d dl_anon=%d phant=%d zn_alloc=%d lsp(tr=%d,fp=%d) unk=%d",
                 anon_elf_hits, anon_topo_hits, dl_anon_backing, dl_phantom_hits,
                 zn_alloc_hits, lsp_mlock_tramp, lsp_fault_trap, unknown_exec_hard);
        hb_add_finding_ex(rep, "B4", "zygisk_anon_elf", "zygisk_mem",
                          "VMA↔Linker 三向闭环 / 隐身 ELF / 反伪装 JIT 审计",
                          1, 70, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED, sum, ev,
                          raw[0] ? raw : NULL);
    } else if (unknown_exec_soft > 0 || (snap->has_gpu_or_webview && rwx_hits > 0)) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Unregistered exec VMAs present alongside GPU/WebView (soft=%d rwx=%d, 0 \\x7fELF)",
                 unknown_exec_soft, rwx_hits);
        hb_add_finding_ex(rep, "B4", "zygisk_anon_elf", "zygisk_mem",
                          "VMA↔Linker 三向闭环 / 隐身 ELF / 反伪装 JIT 审计",
                          2, 10, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "GPU/WebView JIT tolerance applied; no ARM64 \\x7fELF or 3-seg RELRO topology",
                          raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "VMA<->dl_iterate_phdr closed loop intact (%d VMAs, %d registered exec segs)",
                 snap->vma_count, snap->dl_seg_count);
        hb_add_finding_ex(rep, "B4", "zygisk_anon_elf", "zygisk_mem",
                          "VMA↔Linker 三向闭环 / 隐身 ELF / 反伪装 JIT 审计",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "0 hidden ARM64 ELFs, 0 wiped-header 3-seg clusters, verified ART JIT only",
                          raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [B5] Full dl_iterate_phdr GOT + Phase 0b .text Byte Match + Sealed memfd/Env
 * ============================================================================ */
typedef struct {
    const hb_proc_snap_t *snap;
    int total_libs_got;
    int core_libs_text;
    int text_tamper_hits;
    int got_hook_hits;
    char text_ev[340];
    char got_ev[340];
} b5_elf_ctx_t;

static int is_legit_got_target(const hb_proc_snap_t *snap, uintptr_t raw_target) {
    uintptr_t target = hb_strip_code_ptr(raw_target);
    const hb_vma_t *v = hb_find_vma(snap, target, 1);
    if (!v || !v->x) return 0;
    if (v->path[0] != '/') return 0;
    if (strncmp(v->path, "/memfd:", 7) == 0) return 0;
    if (strstr(v->path, "(deleted)") != NULL) return 0;
    if (strstr(v->path, "/data/adb") != NULL || strstr(v->path, "/data/local/tmp") != NULL) return 0;
    /* Must also belong to a linker-registered executable segment (catches custom_linker / stub slabs!) */
    if (!is_in_dl_exec_segs(snap, target)) return 0;
    return 1;
}

static int b5_is_critical_sym(const char *sym_name) {
    if (!sym_name) return 0;
    static const char *const k_crit[] = {
        "openat", "statx", "faccessat", "newfstatat", "dlopen", "prctl",
        "fork", "AIBinder_transact", "__system_property_read_callback"
    };
    for (size_t i = 0; i < sizeof(k_crit) / sizeof(k_crit[0]); i++) {
        if (strcmp(sym_name, k_crit[i]) == 0) return 1;
    }
    return 0;
}

static void b5_check_rel_slot(const struct dl_phdr_info *info, b5_elf_ctx_t *ctx,
                              const Elf64_Rela *rel, const Elf64_Sym *syms,
                              uintptr_t symtab, const char *strs, size_t strsz,
                              const char *kind) {
    uintptr_t slot_addr = (uintptr_t)info->dlpi_addr + (uintptr_t)rel->r_offset;
    if (!hb_is_range_readable(ctx->snap, slot_addr, sizeof(uintptr_t))) return;

    uintptr_t target = 0;
    if (hb_safe_copy_from_self((const void *)slot_addr, &target, sizeof(target)) != 0 || target == 0) return;

    const char *sym_name = "?";
    uint32_t sidx = ELF64_R_SYM(rel->r_info);
    if (syms && strs && hb_is_range_readable(ctx->snap, symtab + (size_t)sidx * sizeof(Elf64_Sym), sizeof(Elf64_Sym))) {
        uint32_t noff = syms[sidx].st_name;
        if (noff < strsz) sym_name = strs + noff;
    }

    uintptr_t clean_t = hb_strip_code_ptr(target);
    if (!is_legit_got_target(ctx->snap, target)) {
        Dl_info dli;
        const hb_vma_t *tv = hb_find_vma(ctx->snap, clean_t, 1);
        if (dladdr((void *)clean_t, &dli) != 0 && dli.dli_fname &&
            dli.dli_fname[0] == '/' && tv && tv->x && tv->path[0] == '/' &&
            strstr(tv->path, "(deleted)") == NULL && strstr(tv->path, "/data/adb") == NULL) {
            return;
        }
        ctx->got_hook_hits++;
        if (ctx->got_ev[0] == '\0') {
            const char *base = strrchr(info->dlpi_name, '/');
            snprintf(ctx->got_ev, sizeof(ctx->got_ev), "%s!%s[%s] -> 0x%lx (%s)",
                     base ? base + 1 : info->dlpi_name, kind, sym_name,
                     (unsigned long)clean_t, (tv && tv->path[0]) ? tv->path : "<anon/unregistered>");
        }
    } else if (b5_is_critical_sym(sym_name)) {
        /* B5+: Block mid-function gadget redirection inside legitimate .so on critical wrappers */
        Dl_info dli;
        if (dladdr((void *)clean_t, &dli) != 0 && dli.dli_saddr != NULL &&
            hb_strip_code_ptr((uintptr_t)dli.dli_saddr) != clean_t) {
            ctx->got_hook_hits++;
            if (ctx->got_ev[0] == '\0') {
                const char *base = strrchr(info->dlpi_name, '/');
                snprintf(ctx->got_ev, sizeof(ctx->got_ev),
                         "%s!%s[%s] -> mid-func gadget 0x%lx != %s(0x%lx)",
                         base ? base + 1 : info->dlpi_name, kind, sym_name,
                         (unsigned long)clean_t, dli.dli_sname ? dli.dli_sname : "?",
                         (unsigned long)hb_strip_code_ptr((uintptr_t)dli.dli_saddr));
            }
        }
    }
}

static void b5_audit_got(const struct dl_phdr_info *info, b5_elf_ctx_t *ctx) {
    const Elf64_Dyn *dyn = NULL;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            uintptr_t daddr = (uintptr_t)info->dlpi_addr + (uintptr_t)info->dlpi_phdr[i].p_vaddr;
            if (hb_is_range_readable(ctx->snap, daddr, info->dlpi_phdr[i].p_memsz)) {
                dyn = (const Elf64_Dyn *)daddr;
            }
            break;
        }
    }
    if (!dyn) return;

    uintptr_t jmprel = 0, rela = 0, symtab = 0, strtab = 0;
    size_t pltrelsz = 0, relasz = 0, strsz = 0;
    int pltrel_type = 0;

    for (const Elf64_Dyn *d = dyn; d->d_tag != DT_NULL; d++) {
        switch (d->d_tag) {
            case DT_JMPREL:   jmprel = (uintptr_t)d->d_un.d_ptr; break;
            case DT_PLTRELSZ: pltrelsz = (size_t)d->d_un.d_val; break;
            case DT_PLTREL:   pltrel_type = (int)d->d_un.d_val; break;
            case DT_RELA:     rela = (uintptr_t)d->d_un.d_ptr; break;
            case DT_RELASZ:   relasz = (size_t)d->d_un.d_val; break;
            case DT_SYMTAB:   symtab = (uintptr_t)d->d_un.d_ptr; break;
            case DT_STRTAB:   strtab = (uintptr_t)d->d_un.d_ptr; break;
            case DT_STRSZ:    strsz = (size_t)d->d_un.d_val; break;
            default: break;
        }
    }
    if (jmprel && jmprel < (uintptr_t)info->dlpi_addr) jmprel += (uintptr_t)info->dlpi_addr;
    if (rela && rela < (uintptr_t)info->dlpi_addr) rela += (uintptr_t)info->dlpi_addr;
    if (symtab && symtab < (uintptr_t)info->dlpi_addr) symtab += (uintptr_t)info->dlpi_addr;
    if (strtab && strtab < (uintptr_t)info->dlpi_addr) strtab += (uintptr_t)info->dlpi_addr;

    const Elf64_Sym *syms = (symtab && hb_is_range_readable(ctx->snap, symtab, sizeof(Elf64_Sym)))
                                ? (const Elf64_Sym *)symtab : NULL;
    const char *strs = (strtab && strsz > 0 && hb_is_range_readable(ctx->snap, strtab, strsz))
                           ? (const char *)strtab : NULL;

    /* 1. DT_JMPREL (R_AARCH64_JUMP_SLOT) */
    if (jmprel != 0 && pltrelsz != 0 && pltrel_type == DT_RELA &&
        hb_is_range_readable(ctx->snap, jmprel, pltrelsz)) {
        size_t n_rel = pltrelsz / sizeof(Elf64_Rela);
        if (n_rel > 65536) n_rel = 65536;
        const Elf64_Rela *relas = (const Elf64_Rela *)jmprel;
        for (size_t i = 0; i < n_rel; i++) {
            if (ELF64_R_TYPE(relas[i].r_info) != R_AARCH64_JUMP_SLOT) continue;
            b5_check_rel_slot(info, ctx, &relas[i], syms, symtab, strs, strsz, "GOT");
        }
    }

    /* 2. B5+: DT_RELA (R_AARCH64_GLOB_DAT on STT_FUNC symbols — catches -fno-plt!) */
    if (rela != 0 && relasz != 0 && syms != NULL &&
        hb_is_range_readable(ctx->snap, rela, relasz)) {
        size_t n_rel = relasz / sizeof(Elf64_Rela);
        if (n_rel > 65536) n_rel = 65536;
        const Elf64_Rela *relas = (const Elf64_Rela *)rela;
        for (size_t i = 0; i < n_rel; i++) {
            if (ELF64_R_TYPE(relas[i].r_info) != R_AARCH64_GLOB_DAT) continue;
            uint32_t sidx = ELF64_R_SYM(relas[i].r_info);
            if (!hb_is_range_readable(ctx->snap, symtab + (size_t)sidx * sizeof(Elf64_Sym), sizeof(Elf64_Sym))) continue;
            if (ELF64_ST_TYPE(syms[sidx].st_info) != STT_FUNC) continue;
            b5_check_rel_slot(info, ctx, &relas[i], syms, symtab, strs, strsz, "GLOB_DAT");
        }
    }
}

static void b5_audit_text(const struct dl_phdr_info *info, b5_elf_ctx_t *ctx) {
    long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)info->dlpi_name,
                              O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return;

    struct stat st;
    if (fstat((int)fd, &st) != 0 || st.st_size <= 0) {
        hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
        return;
    }

    uint8_t *disk = (uint8_t *)mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, (int)fd, 0);
    hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
    if (disk == MAP_FAILED) return;

    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X) || ph->p_filesz == 0) continue;
        if (ph->p_align > 0 && ph->p_align < ctx->snap->page_size) continue;
        if (ph->p_offset + ph->p_filesz > (size_t)st.st_size) continue;

        uintptr_t mem_addr = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
        size_t cmp_len = (size_t)ph->p_filesz;
        /* B5+: Raise cap to 32MB so full libart.so .text is compared byte-for-byte */
        if (cmp_len > 32 * 1024 * 1024) cmp_len = 32 * 1024 * 1024;
        if (!hb_is_range_readable(ctx->snap, mem_addr, cmp_len)) continue;

        const uint8_t *mem = (const uint8_t *)mem_addr;
        const uint8_t *ref = disk + ph->p_offset;
        if (memcmp(mem, ref, cmp_len) != 0) {
            size_t off = 0;
            while (off + 4 <= cmp_len && memcmp(mem + off, ref + off, 4) == 0) off += 4;
            uint32_t insn_mem = 0, insn_ref = 0;
            if (off + 4 <= cmp_len) {
                memcpy(&insn_mem, mem + off, 4);
                memcpy(&insn_ref, ref + off, 4);
            }
            ctx->text_tamper_hits++;
            if (ctx->text_ev[0] == '\0') {
                const char *base = strrchr(info->dlpi_name, '/');
                snprintf(ctx->text_ev, sizeof(ctx->text_ev),
                         "%s .text+0x%zx modified: mem=0x%08x disk=0x%08x",
                         base ? base + 1 : info->dlpi_name, off, insn_mem, insn_ref);
            }
            break;
        }
    }

    munmap(disk, (size_t)st.st_size);
}

static int b5_dl_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    b5_elf_ctx_t *ctx = (b5_elf_ctx_t *)data;
    if (!info->dlpi_name || info->dlpi_name[0] != '/') return 0;

    /* Audit GOT across ALL loaded file-backed libraries (up to 256 libs) */
    if (ctx->total_libs_got < 256) {
        ctx->total_libs_got++;
        b5_audit_got(info, ctx);
    }

    /* Phase 0b: disk-vs-mem .text byte comparison on core runtime ELFs */
    const char *base = strrchr(info->dlpi_name, '/');
    base = base ? (base + 1) : info->dlpi_name;
    if (hb_is_preloaded_core_elf(info->dlpi_name) ||
        strcmp(base, "libnativehelper.so") == 0 ||
        strcmp(base, "libdl.so") == 0) {
        ctx->core_libs_text++;
        b5_audit_text(info, ctx);
    }
    return 0;
}

static int is_legit_non_exec_memfd_name(const char *t) {
    static const char *const k_ok[] = {
        "jit", "ashmem", "gralloc", "dmabuf", "CursorWindow", "SurfaceFlinger",
        "hwui", "skia", "SharedMemory", "binder", "perfetto", "audio", "aaudio",
        "webview", "v8", "dalvik", "oplus", "miui", "compose", "font", "vulkan",
        "egl", "gles", "parcel", "InputChannel", "BLAST"
    };
    for (size_t i = 0; i < sizeof(k_ok) / sizeof(k_ok[0]); i++) {
        if (strcasestr(t, k_ok[i]) != NULL) return 1;
    }
    return 0;
}

void hb_probe_b5_elf_got_text_env(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    b5_elf_ctx_t ectx;
    memset(&ectx, 0, sizeof(ectx));
    ectx.snap = snap;
    dl_iterate_phdr(b5_dl_cb, &ectx);

    rep->elf_libs_checked     = ectx.total_libs_got;
    rep->elf_text_tamper_hits = ectx.text_tamper_hits;
    rep->elf_got_hook_hits    = ectx.got_hook_hits;

    uint64_t dur_elf = hb_monotonic_us() - t0;

    char raw_text[256] = "", raw_got[256] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw_text, sizeof(raw_text),
                 "{\"coreLibsTextChecked\":%d,\"textTamperHits\":%d}",
                 ectx.core_libs_text, ectx.text_tamper_hits);
        snprintf(raw_got, sizeof(raw_got),
                 "{\"totalLibsGotChecked\":%d,\"gotHookHits\":%d}",
                 ectx.total_libs_got, ectx.got_hook_hits);
    }

    if (ectx.text_tamper_hits > 0) {
        char sum[200];
        snprintf(sum, sizeof(sum), "%d core ELF .text segment(s) modified vs on-disk image", ectx.text_tamper_hits);
        hb_add_finding_ex(rep, "B5", "zygisk_elf_text", "zygisk_elf",
                          "核心 ELF .text 磁盘-内存逐字节比对 (Dobby/Inline)",
                          1, 70, 0, HB_ISO_IN_PROC, dur_elf, HB_VERDICT_DETECTED,
                          sum, ectx.text_ev, raw_text[0] ? raw_text : NULL);
    } else {
        char sum[200];
        snprintf(sum, sizeof(sum), "%d core ELF .text segments match on-disk images byte-for-byte",
                 ectx.core_libs_text);
        hb_add_finding_ex(rep, "B5", "zygisk_elf_text", "zygisk_elf",
                          "核心 ELF .text 磁盘-内存逐字节比对 (Dobby/Inline)",
                          1, 0, 0, HB_ISO_IN_PROC, dur_elf, HB_VERDICT_CLEAN,
                          sum, "app_process64/libc/libart/libandroid_runtime/libbinder/linker64 intact",
                          raw_text[0] ? raw_text : NULL);
    }

    if (ectx.got_hook_hits > 0) {
        char sum[200];
        snprintf(sum, sizeof(sum), "%d PLT/GOT slot(s) redirected outside registered file-backed .so",
                 ectx.got_hook_hits);
        hb_add_finding_ex(rep, "B5", "zygisk_elf_got", "zygisk_elf",
                          "全量 ELF PLT/GOT 归属审计 (YukiPLT/LSPlt/ReZygisk)",
                          1, 70, 0, HB_ISO_IN_PROC, dur_elf, HB_VERDICT_DETECTED,
                          sum, ectx.got_ev, raw_got[0] ? raw_got : NULL);
    } else {
        char sum[200];
        snprintf(sum, sizeof(sum), "All PLT/GOT slots across %d loaded ELFs resolve to registered file-backed .so",
                 ectx.total_libs_got);
        hb_add_finding_ex(rep, "B5", "zygisk_elf_got", "zygisk_elf",
                          "全量 ELF PLT/GOT 归属审计 (YukiPLT/LSPlt/ReZygisk)",
                          1, 0, 0, HB_ISO_IN_PROC, dur_elf, HB_VERDICT_CLEAN,
                          sum, "TBI/MTE-safe full dl_iterate_phdr GOT audit passed",
                          raw_got[0] ? raw_got : NULL);
    }

    /* Name-agnostic sealed memfd / SO_PEERCRED uid==0 / threads / NativeBridge audit */
    uint64_t t1 = hb_monotonic_us();
    int fd_hits = 0, sealed_memfd = 0, root_sock_hits = 0, small_ros_memfd = 0, thr_hits = 0;
    char env_ev[340] = "";

    /* 1. Check frozen FD snapshot */
    for (int i = 0; i < snap->fd_count; i++) {
        const hb_fd_entry_t *fe = &snap->fds[i];
        if (strstr(fe->target, "/data/adb") || strstr(fe->target, "zygisk") ||
            strstr(fe->target, "lspd") || strstr(fe->target, "lsposed") ||
            strstr(fe->target, "riru") || strstr(fe->target, "frida")) {
            fd_hits++;
            if (env_ev[0] == '\0') snprintf(env_ev, sizeof(env_ev), "fd=%d -> %s", fe->fd_num, fe->target);
            continue;
        }
        /* Sealed read-only memfd (F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW) non-JIT! */
        if (fe->seals >= 0 && strstr(fe->target, "jit") == NULL && !is_legit_non_exec_memfd_name(fe->target)) {
            int ro_sealed = ((fe->seals & (F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW)) ==
                             (F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW));
            if (ro_sealed) {
                sealed_memfd++;
                if (env_ev[0] == '\0') {
                    snprintf(env_ev, sizeof(env_ev), "sealed non-JIT memfd fd=%d seals=0x%x target=%s",
                             fe->fd_num, fe->seals, fe->target);
                }
            }
        }
        /* Root-peer UNIX socket NOT pointing to standard /dev/socket/ (e.g. ZN companion socket) */
        if (fe->peer_uid == 0 && rep->uid != 0) {
            int is_std_dev_sock = (strncmp(fe->peer_addr, "/dev/socket/", 12) == 0);
            if (!is_std_dev_sock && fe->peer_addr[0] != '\0') {
                root_sock_hits++;
                if (env_ev[0] == '\0') {
                    snprintf(env_ev, sizeof(env_ev), "root-peer UNIX socket fd=%d peer_pid=%d addr=%s",
                             fe->fd_num, fe->peer_pid, fe->peer_addr);
                }
            }
        }
    }

    /* 2. Check frozen smaps for unknown small r--s /memfd: (ProcessFlags shared cache pattern) */
    for (int i = 0; i < snap->vma_count; i++) {
        const hb_vma_t *v = &snap->vmas[i];
        if (strncmp(v->path, "/memfd:", 7) != 0) continue;
        if (v->r && !v->w && !v->x && v->s && v->size_kb >= 4 && v->size_kb <= 256) {
            if (!is_legit_non_exec_memfd_name(v->path)) {
                small_ros_memfd++;
                if (env_ev[0] == '\0') {
                    snprintf(env_ev, sizeof(env_ev), "unknown small r--s memfd (%ldkB) %s", v->size_kb, v->path);
                }
            }
        }
    }

    /* 3. /proc/self/task thread audit */
    DIR *dt = opendir("/proc/self/task");
    if (dt) {
        struct dirent *de;
        while ((de = readdir(dt)) != NULL) {
            if (!isdigit((unsigned char)de->d_name[0])) continue;
            int tid = atoi(de->d_name);
            if (ctx->opts.worker_tid > 0 && tid == ctx->opts.worker_tid) continue;
            char p[64], comm[64] = "";
            snprintf(p, sizeof(p), "/proc/self/task/%s/comm", de->d_name);
            char *cb = NULL;
            if (hb_raw_read_file(p, &cb, NULL, NULL) == 0 && cb) {
                snprintf(comm, sizeof(comm), "%s", cb);
                free(cb);
                size_t l = strlen(comm);
                while (l > 0 && (comm[l - 1] == '\n' || comm[l - 1] == '\r')) comm[--l] = '\0';
                if (strstr(comm, "gum-js") || strstr(comm, "gmain") ||
                    strstr(comm, "frida") || strstr(comm, "zygisk") ||
                    strstr(comm, "lspd") || strstr(comm, "xposed")) {
                    thr_hits++;
                    if (env_ev[0] == '\0') snprintf(env_ev, sizeof(env_ev), "suspicious thread tid=%d comm=%s", tid, comm);
                }
            }
        }
        closedir(dt);
    }

    /* 4. NativeBridge check */
    char nb[PROP_VALUE_MAX] = "";
    __system_property_get("ro.dalvik.vm.native.bridge", nb);
    int nb_susp = (nb[0] != '\0' && strcmp(nb, "0") != 0 &&
                   strcmp(nb, "libhoudini.so") != 0 && strcmp(nb, "libndk_translation.so") != 0);

    rep->suspicious_fd_hits = fd_hits + sealed_memfd + root_sock_hits;
    rep->suspicious_thread_hits = thr_hits;

    char esc_nb[192];
    hb_json_escape_str(nb[0] ? nb : "0", esc_nb, sizeof(esc_nb));

    char raw_env[384] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw_env, sizeof(raw_env),
                 "{\"fdsScanned\":%d,\"fdHits\":%d,\"sealedMemfd\":%d,\"rootSockHits\":%d,"
                 "\"smallRosMemfd\":%d,\"threadHits\":%d,\"tracerPid\":%d,\"nativeBridge\":\"%s\"}",
                 snap->fd_count, fd_hits, sealed_memfd, root_sock_hits,
                 small_ros_memfd, thr_hits, rep->tracer_pid, esc_nb);
    }

    /* Keep explicit root/injection FD, thread, & TracerPid as Tier 1;
     * treat unwhitelisted sealed memfd & non-/dev/socket root sockets as Tier 2 heuristic
     * so Android 15-18 OEM shared-memory / vendor daemon sockets never FP as Tier-1 root! */
    uint64_t dur_env = hb_monotonic_us() - t1;
    if (fd_hits > 0 || thr_hits > 0 || rep->tracer_pid > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Process injection artifacts: fd=%d thr=%d tracer=%d (sealed=%d root_sock=%d)",
                 fd_hits, thr_hits, rep->tracer_pid, sealed_memfd, root_sock_hits);
        hb_add_finding_ex(rep, "B5", "zygisk_env", "zygisk_mem",
                          "进程 FD / 密封 memfd / SO_PEERCRED / 线程审计",
                          1, 60, 0, HB_ISO_IN_PROC, dur_env, HB_VERDICT_DETECTED,
                          sum, env_ev[0] ? env_ev : "TracerPid != 0",
                          raw_env[0] ? raw_env : NULL);
    } else if (sealed_memfd > 0 || root_sock_hits > 0 || nb_susp || small_ros_memfd > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Heuristic env signal: sealed_memfd=%d root_sock=%d small_ros=%d nativeBridge=%s",
                 sealed_memfd, root_sock_hits, small_ros_memfd, nb[0] ? nb : "0");
        hb_add_finding_ex(rep, "B5", "zygisk_env", "zygisk_mem",
                          "进程 FD / 密封 memfd / SO_PEERCRED / 线程审计",
                          2, 25, 0, HB_ISO_IN_PROC, dur_env, HB_VERDICT_SUSPICIOUS,
                          sum, env_ev[0] ? env_ev : nb, raw_env[0] ? raw_env : NULL);
    } else {
        char cev[200];
        snprintf(cev, sizeof(cev), "fds=%d tracerPid=0 nativeBridge=%s sealed_memfd=0 root_sock=0",
                 snap->fd_count, nb[0] ? nb : "0");
        hb_add_finding_ex(rep, "B5", "zygisk_env", "zygisk_mem",
                          "进程 FD / 密封 memfd / SO_PEERCRED / 线程审计",
                          2, 0, 0, HB_ISO_IN_PROC, dur_env, HB_VERDICT_CLEAN,
                          "Process FDs, sealed memfd, peer sockets & threads clean",
                          cev, raw_env[0] ? raw_env : NULL);
    }
}

/* ============================================================================
 * [B10] ZN-2: [anon:cfi shadow] <-> dl_iterate_phdr Zero-Residue Audit
 * Pierces builtin linker + anonymous_memory + DLCLOSE_MODULE_LIBRARY unload!
 * ============================================================================ */
typedef struct {
    uintptr_t start;
    uintptr_t end;
} dl_env_t;

typedef struct {
    dl_env_t items[2048];
    int count;
    size_t page_size;
} dl_env_list_t;

static int collect_dl_envelopes_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    dl_env_list_t *el = (dl_env_list_t *)data;
    if (el->count >= 2046) return 0;
    size_t pg = el->page_size ? el->page_size : 4096;
    uintptr_t min_a = (uintptr_t)-1, max_a = 0;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const Elf64_Phdr *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
        uintptr_t s = ((uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr) & ~(pg - 1);
        uintptr_t e = ((uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr + (uintptr_t)ph->p_memsz + pg - 1) & ~(pg - 1);
        if (s < min_a) min_a = s;
        if (e > max_a) max_a = e;
    }
    if (max_a > min_a) {
        el->items[el->count].start = min_a;
        el->items[el->count].end   = max_a;
        el->count++;
    }
    return 0;
}

void hb_probe_b10_cfi_shadow(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;
    size_t pg = snap->page_size ? snap->page_size : 4096;

    /* Bionic maps [anon:cfi shadow] as multiple adjacent VMAs: huge ---p regions plus small r--p regions.
     * Index 0 (VA 0x0) ALWAYS starts at the lowest-address [anon:cfi shadow] VMA (including ---p!),
     * while we ONLY mincore()/read the readable (r--p) slices! */
    uintptr_t true_shadow_base = (uintptr_t)-1;
    uintptr_t true_shadow_end = 0;
    int readable_slices = 0;
    for (int i = 0; i < snap->vma_count; i++) {
        if (strcmp(snap->vmas[i].path, "[anon:cfi shadow]") == 0) {
            if (snap->vmas[i].start < true_shadow_base) true_shadow_base = snap->vmas[i].start;
            if (snap->vmas[i].end > true_shadow_end) true_shadow_end = snap->vmas[i].end;
            if (snap->vmas[i].r) readable_slices++;
        }
    }

    if (true_shadow_base == (uintptr_t)-1 || true_shadow_end <= true_shadow_base || readable_slices == 0) {
        uint64_t dur = hb_monotonic_us() - t0;
        hb_add_finding_ex(rep, "B10", "zygisk_cfi_shadow", "zygisk_mem",
                          "CFI Shadow 零残影不变量 (Zygisk Next 内置链接器)",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "No readable [anon:cfi shadow] VMA present in process",
                          "gracefully skipped (CFI shadow not initialized)",
                          "{\"shadowFound\":false}");
        return;
    }

    dl_env_list_t *envs = (dl_env_list_t *)calloc(1, sizeof(dl_env_list_t));
    if (!envs) return;
    envs->page_size = pg;
    dl_iterate_phdr(collect_dl_envelopes_cb, envs);
    if (snap->auxv.at_sysinfo_ehdr != 0 && envs->count < 2048) {
        envs->items[envs->count].start = snap->auxv.at_sysinfo_ehdr;
        envs->items[envs->count].end   = snap->auxv.at_sysinfo_ehdr + pg * 4;
        envs->count++;
    }

    /* Scan resident pages ONLY inside readable [anon:cfi shadow] slices -> 0 B RSS growth & exact slot index! */
    unsigned char vec[1024];
    uint16_t *page_copy = (uint16_t *)malloc(pg);
    if (!page_copy) {
        free(envs);
        return;
    }
    int dl_refreshed = 0;
    size_t resident_pages = 0;
    int unchecked_granules = 0;
    int orphan_unmapped = 0;
    int orphan_mapped = 0;
    char ev[350] = "";

    for (int sv = 0; sv < snap->vma_count; sv++) {
        const hb_vma_t *sh = &snap->vmas[sv];
        if (strcmp(sh->path, "[anon:cfi shadow]") != 0 || !sh->r || sh->end <= sh->start) continue;

        for (uintptr_t cur = sh->start; cur < sh->end; ) {
            size_t rem_pages = (size_t)((sh->end - cur) / pg);
            size_t chunk_pages = (rem_pages > 1024) ? 1024 : rem_pages;
            size_t chunk_bytes = chunk_pages * pg;

            if (mincore((void *)cur, chunk_bytes, vec) == 0) {
                for (size_t p = 0; p < chunk_pages; p++) {
                    if (!(vec[p] & 1u)) continue;
                    resident_pages++;
                    if (hb_safe_copy_from_self((const void *)(cur + p * pg), page_copy, pg) != 0) continue;
                    const uint16_t *slots = page_copy;
                    size_t n_slots = pg / sizeof(uint16_t);
                    size_t base_slot_idx = (size_t)((cur + p * pg - true_shadow_base) / sizeof(uint16_t));
                    for (size_t si = 0; si < n_slots; si++) {
                        if (slots[si] != 0x0001U) continue; /* CFIShadow::kUncheckedShadow == 1 */
                        unchecked_granules++;
                        uintptr_t g_start = (uintptr_t)(base_slot_idx + si) << 18;
                        uintptr_t g_end   = g_start + (1ULL << 18);

                        int intersects_dl = 0;
                        for (int k = 0; k < envs->count; k++) {
                            if (g_start < envs->items[k].end && g_end > envs->items[k].start) {
                                intersects_dl = 1;
                                break;
                            }
                        }
                        /* Re-check dl_iterate_phdr once on apparent miss to eliminate concurrent dlopen() race! */
                        if (!intersects_dl && !dl_refreshed) {
                            dl_refreshed = 1;
                            envs->count = 0;
                            dl_iterate_phdr(collect_dl_envelopes_cb, envs);
                            if (snap->auxv.at_sysinfo_ehdr != 0 && envs->count < 2048) {
                                envs->items[envs->count].start = snap->auxv.at_sysinfo_ehdr;
                                envs->items[envs->count].end   = snap->auxv.at_sysinfo_ehdr + pg * 4;
                                envs->count++;
                            }
                            for (int k = 0; k < envs->count; k++) {
                                if (g_start < envs->items[k].end && g_end > envs->items[k].start) {
                                    intersects_dl = 1;
                                    break;
                                }
                            }
                        }
                        if (!intersects_dl) {
                            int has_vma = 0;
                            const char *vname = "<unmapped>";
                            for (int vi = 0; vi < snap->vma_count; vi++) {
                                if (snap->vmas[vi].start < g_end && snap->vmas[vi].end > g_start) {
                                    has_vma = 1;
                                    vname = snap->vmas[vi].path[0] ? snap->vmas[vi].path : "<unnamed>";
                                    break;
                                }
                            }
                            if (has_vma) orphan_mapped++;
                            else orphan_unmapped++;
                            if (ev[0] == '\0') {
                                snprintf(ev, sizeof(ev),
                                         "CFI kUncheckedShadow(0x0001) orphan granule 0x%lx-0x%lx (%s, 0 dl_iterate_phdr overlap)",
                                         (unsigned long)g_start, (unsigned long)g_end, vname);
                            }
                        }
                    }
                }
            }
            cur += chunk_bytes;
        }
    }

    free(page_copy);
    free(envs);

    size_t shadow_mb = (size_t)((true_shadow_end - true_shadow_base) / (1024ULL * 1024ULL));
    char raw[420] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"shadowFound\":true,\"shadowSizeMb\":%zu,\"readableSlices\":%d,\"residentPages\":%zu,"
                 "\"uncheckedGranules\":%d,\"orphanUnmapped\":%d,\"orphanMapped\":%d}",
                 shadow_mb, readable_slices, resident_pages, unchecked_granules, orphan_unmapped, orphan_mapped);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (orphan_unmapped > 0 || orphan_mapped > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "CFI shadow residue detected: orphan_unmapped=%d orphan_mapped=%d (total 0x0001=%d)",
                 orphan_unmapped, orphan_mapped, unchecked_granules);
        hb_add_finding_ex(rep, "B10", "zygisk_cfi_shadow", "zygisk_mem",
                          "CFI Shadow 零残影不变量 (Zygisk Next 内置链接器)",
                          1, 70, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "CFI shadow intact (%zu resident pages, %d unchecked granules all match registered DSOs)",
                 resident_pages, unchecked_granules);
        hb_add_finding_ex(rep, "B10", "zygisk_cfi_shadow", "zygisk_mem",
                          "CFI Shadow 零残影不变量 (Zygisk Next 内置链接器)",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "0 orphan kUncheckedShadow(0x0001) granules outside dl_iterate_phdr envelopes",
                          raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [B11] LSP-B1/B3: @lsp_dex2oat<stat_hex> Abstract UNIX Socket Kernel Oracle
 * Detects LSPosed v2.2.3 EVEN WHEN APP IS UNSCOPED / NOT INJECTED / UMOUNTED!
 * ============================================================================ */
static int build_lsp_dex2oat_sockname(const char *path, char out[41]) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    const uint64_t fields[5] = {
        (uint64_t)st.st_ino,
        (uint64_t)st.st_dev,
        (uint64_t)st.st_mtim.tv_nsec,
        (uint64_t)st.st_mtim.tv_sec,
        (uint64_t)st.st_size
    };
    static const char k_hex[] = "0123456789abcdef";
    memcpy(out, "lsp_dex2oat", 11);
    size_t len = 11;
    int idx = 0;
    uint64_t cur = 0;
    while (len < 40) {
        if (cur == 0) {
            if (idx >= 5) break;
            cur = fields[idx++];
            continue;
        }
        out[len++] = k_hex[cur & 0xfU];
        cur >>= 4;
    }
    out[len] = '\0';
    return (int)len;
}

static int probe_abstract_unix_connect(const char *name, size_t len) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    addr.sun_path[0] = '\0';
    if (len > sizeof(addr.sun_path) - 2) len = sizeof(addr.sun_path) - 2;
    memcpy(addr.sun_path + 1, name, len);
    socklen_t alen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + len);
    int rc = connect(fd, (struct sockaddr *)&addr, alen);
    int err = (rc == 0) ? 0 : errno;
    close(fd);
    return err;
}

void hb_probe_b11_lsp_dex2oat_oracle(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;

    /* 1. Negative calibration control: MUST return ECONNREFUSED (111) */
    char ctrl_name[48];
    int ctrl_len = snprintf(ctrl_name, sizeof(ctrl_name), "lsp_dex2oat_ctrl_%d", (int)getpid());
    int ctrl_err = probe_abstract_unix_connect(ctrl_name, (size_t)ctrl_len);
    int ctrl_valid = (ctrl_err == ECONNREFUSED);

    static const char *const k_targets[] = {
        "/apex/com.android.art/bin/dex2oat64",
        "/apex/com.android.art/bin/dex2oat32",
        "/apex/com.android.art/bin/dex2oatd64",
        "/apex/com.android.art/bin/dex2oatd32",
        "/apex/com.android.runtime/bin/dex2oat"
    };

    int probed_cnt = 0;
    int first_stat_err = 0;
    int sock_hits = 0;
    int bind_mount_hits = 0;
    char hit_ev[350] = "";
    char first_sock[48] = "";
    int first_err = -1;

    for (size_t i = 0; i < sizeof(k_targets) / sizeof(k_targets[0]); i++) {
        char sname[41];
        int slen = build_lsp_dex2oat_sockname(k_targets[i], sname);
        if (slen <= 0) {
            if (first_stat_err == 0) first_stat_err = errno;
            continue;
        }
        probed_cnt++;

        int err = probe_abstract_unix_connect(sname, (size_t)slen);
        if (first_sock[0] == '\0') {
            snprintf(first_sock, sizeof(first_sock), "%s", sname);
            first_err = err;
        }
        /* Kernel unix_stream_connect() runs unix_find_other() BEFORE security_unix_stream_connect():
         * absent -> ECONNREFUSED(111); present -> EACCES(13) / 0 / EAGAIN(11)! */
        if (ctrl_valid && (err == EACCES || err == 0 || err == EAGAIN)) {
            sock_hits++;
            if (hit_ev[0] == '\0') {
                snprintf(hit_ev, sizeof(hit_ev),
                         "LSP-B1 active @%s for %s (connect err=%d vs ctrl ECONNREFUSED)",
                         sname, k_targets[i], err);
            }
        }

        /* LSP-B3 Tier-2 check: /apex/.../dex2oat* must reside on a read-only filesystem (W_OK == -EROFS) */
        long wr = hb_raw_syscall6(__NR_faccessat, AT_FDCWD, (long)(uintptr_t)k_targets[i], W_OK, 0, 0, 0);
        if (wr != -EROFS) {
            struct statfs sfs;
            if (statfs(k_targets[i], &sfs) == 0 && !(sfs.f_flags & ST_RDONLY)) {
                bind_mount_hits++;
                if (hit_ev[0] == '\0') {
                    snprintf(hit_ev, sizeof(hit_ev),
                             "LSP-B3 writable/bind-mounted %s (W_OK=%ld, f_flags=0x%lx)",
                             k_targets[i], wr, (unsigned long)sfs.f_flags);
                }
            }
        }
    }

    /* LSP-B3 Tier-3 check: dalvik.vm.dex2oat-flags=--inline-max-code-units=0 */
    char dflags[PROP_VALUE_MAX] = "";
    __system_property_get("dalvik.vm.dex2oat-flags", dflags);
    int prop_noinline = (strstr(dflags, "--inline-max-code-units=0") != NULL);
    if (prop_noinline && hit_ev[0] == '\0') {
        snprintf(hit_ev, sizeof(hit_ev), "LSP-B3 dalvik.vm.dex2oat-flags='%s' (global no-inline resetprop!)", dflags);
    }

    char esc_dflags[192];
    hb_json_escape_str(dflags, esc_dflags, sizeof(esc_dflags));

    char raw[576] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"ctrlErr\":%d,\"ctrlValid\":%s,\"targetsProbed\":%d,\"firstStatErr\":%d,"
                 "\"firstSock\":\"@%s\",\"firstErr\":%d,\"sockHits\":%d,\"bindMountHits\":%d,"
                 "\"dex2oatFlags\":\"%s\",\"propNoInline\":%d}",
                 ctrl_err, ctrl_valid ? "true" : "false", probed_cnt, first_stat_err,
                 first_sock, first_err, sock_hits, bind_mount_hits, esc_dflags, prop_noinline);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (sock_hits > 0 || bind_mount_hits > 0 || prop_noinline > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "LSPosed v2.x daemon/dex2oat active: sock=%d bind=%d prop_noinline=%d (ctrl=ECONNREFUSED)",
                 sock_hits, bind_mount_hits, prop_noinline);
        hb_add_finding_ex(rep, "B11", "lsp_dex2oat_oracle", "zygisk_mem",
                          "LSPosed Dex2Oat 抽象 Socket 与降级通道预言机",
                          1, 70, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, hit_ev, raw[0] ? raw : NULL);
    } else if (probed_cnt == 0) {
        char uev[220];
        snprintf(uev, sizeof(uev), "stat(dex2oat_exec) blocked by SELinux (errno=%d); ctrl=%d flags='%s'",
                 first_stat_err, ctrl_err, dflags);
        hb_add_finding_ex(rep, "B11", "lsp_dex2oat_oracle", "zygisk_mem",
                          "LSPosed Dex2Oat 抽象 Socket 与降级通道预言机",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "SELinux denies stat(dex2oat_exec) in untrusted_app sandbox; fallback flags clean",
                          uev, raw[0] ? raw : NULL);
    } else if (!ctrl_valid) {
        hb_add_finding_ex(rep, "B11", "lsp_dex2oat_oracle", "zygisk_mem",
                          "LSPosed Dex2Oat 抽象 Socket 与降级通道预言机",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "Abstract UNIX socket negative control did not return ECONNREFUSED",
                          "skipped safely to prevent false positive", raw[0] ? raw : NULL);
    } else {
        char cev[220];
        snprintf(cev, sizeof(cev), "probed=%d ctrl=ECONNREFUSED(111) first=@%s(err=%d) flags='%s'",
                 probed_cnt, first_sock, first_err, dflags);
        hb_add_finding_ex(rep, "B11", "lsp_dex2oat_oracle", "zygisk_mem",
                          "LSPosed Dex2Oat 抽象 Socket 与降级通道预言机",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN,
                          "No @lsp_dex2oat abstract socket or dex2oat wrapper detected",
                          cev, raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [B12] Read-Only sigaction() Handler Ownership & sigaltstack() Closed-Loop Audit
 * Detects LSPlant Trap Hook / Frida / anonymous SIGSEGV/SIGTRAP signal hijack (<5 us).
 * ============================================================================ */
void hb_probe_b12_sigaction_audit(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    static const int k_sigs[5] = { SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGABRT };
    static const char *const k_names[5] = { "SIGSEGV", "SIGBUS", "SIGILL", "SIGTRAP", "SIGABRT" };

    int handlers_active = 0;
    int bad_handlers = 0;
    int altstack_bad = 0;
    char ev[350] = "";
    char desc[256] = "";
    size_t dlen = 0;

    for (int i = 0; i < 5; i++) {
        struct sigaction old;
        memset(&old, 0, sizeof(old));
        if (sigaction(k_sigs[i], NULL, &old) != 0) continue;

        uintptr_t raw_h = (old.sa_flags & SA_SIGINFO)
                              ? (uintptr_t)old.sa_sigaction
                              : (uintptr_t)old.sa_handler;
        if (raw_h == (uintptr_t)SIG_DFL || raw_h == (uintptr_t)SIG_IGN || raw_h == 0) {
            dlen = hb_sb_appendf(desc, sizeof(desc), dlen, "%s=DFL ", k_names[i]);
            continue;
        }
        handlers_active++;
        uintptr_t hptr = hb_strip_code_ptr(raw_h);
        const hb_vma_t *hv = hb_find_vma(snap, hptr, 1);
        int ok = (hv && hv->x && hv->path[0] == '/' &&
                  strncmp(hv->path, "/memfd:", 7) != 0 &&
                  strstr(hv->path, "(deleted)") == NULL &&
                  strstr(hv->path, "/data/adb") == NULL &&
                  is_in_dl_exec_segs(snap, hptr));
        if (!ok) {
            Dl_info dli;
            if (dladdr((void *)hptr, &dli) != 0 && dli.dli_fname && dli.dli_fname[0] == '/' &&
                hv && hv->x && hv->path[0] == '/' &&
                strncmp(hv->path, "/memfd:", 7) != 0 &&
                strstr(hv->path, "(deleted)") == NULL &&
                strstr(hv->path, "/data/adb") == NULL) {
                ok = 1;
            }
        }
        const char *bn = (hv && hv->path[0]) ? strrchr(hv->path, '/') : NULL;
        const char *sname = bn ? (bn + 1) : ((hv && hv->path[0]) ? hv->path : "<anon>");
        dlen = hb_sb_appendf(desc, sizeof(desc), dlen, "%s=%s ", k_names[i], sname);

        if (!ok) {
            bad_handlers++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev),
                         "%s handler=0x%lx -> %s (outside registered file-backed .so!)",
                         k_names[i], (unsigned long)hptr,
                         (hv && hv->path[0]) ? hv->path : "<anon/unmapped>");
            }
        }
    }

    stack_t oss;
    memset(&oss, 0, sizeof(oss));
    int alt_active = 0;
    if (sigaltstack(NULL, &oss) == 0 && oss.ss_sp != NULL && !(oss.ss_flags & SS_DISABLE)) {
        alt_active = 1;
        uintptr_t sp = hb_strip_data_ptr((uintptr_t)oss.ss_sp);
        const hb_vma_t *sv = hb_find_vma(snap, sp, 0);
        if (sv && (sv->x || strstr(sv->path, "(deleted)") != NULL ||
                   strncmp(sv->path, "/memfd:", 7) == 0)) {
            altstack_bad = 1;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "sigaltstack ss_sp=0x%lx in exec/deleted VMA (%s)",
                         (unsigned long)sp, sv->path[0] ? sv->path : "<unnamed>");
            }
        }
    }

    char esc_desc[384];
    hb_json_escape_str(desc, esc_desc, sizeof(esc_desc));
    char raw[576] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"handlersActive\":%d,\"badHandlers\":%d,\"altStackActive\":%d,"
                 "\"altStackBad\":%d,\"handlers\":\"%s\"}",
                 handlers_active, bad_handlers, alt_active, altstack_bad, esc_desc);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (bad_handlers > 0 || altstack_bad > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Signal handler ownership break: bad_handlers=%d altstack_bad=%d (active=%d)",
                 bad_handlers, altstack_bad, handlers_active);
        hb_add_finding_ex(rep, "B12", "zygisk_sigaction", "zygisk_mem",
                          "信号处理器归属与 sigaltstack 闭环审计",
                          1, 70, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "All %d active signal handlers & sigaltstack resolve inside registered file-backed .so",
                 handlers_active);
        hb_add_finding_ex(rep, "B12", "zygisk_sigaction", "zygisk_mem",
                          "信号处理器归属与 sigaltstack 闭环审计",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN,
                          sum, desc[0] ? desc : "all 5 fatal signals default",
                          raw[0] ? raw : NULL);
    }
}
