#define _GNU_SOURCE
#include "hb_internal.h"

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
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

/* ============================================================================
 * [C1] EROFS statx() Driver Metadata Fingerprint (Immune to touch + chcon)
 * ============================================================================ */
void hb_probe_c1_erofs_statx(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_vfs_walk_t *w = &ctx->vfs;
    hb_native_report_t *rep = ctx->rep;

    int hits = w->c1_attr_mask_hits + w->c1_no_immutable_hits +
               w->c1_btime_hits + w->c1_ctime_live_hits + w->c1_legacy_erofs_hits +
               w->c1_kasumi_ino_hits + w->c1_vdir_xattr_hits;

    char raw[576] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"erofsFiles\":%d,\"ext4Files\":%d,\"attrMaskHits\":%d,"
                 "\"noImmutableHits\":%d,\"btimeHits\":%d,\"ctimeLiveHits\":%d,"
                 "\"legacyHits\":%d,\"kasumiInoHits\":%d,\"vdirXattrHits\":%d}",
                 w->erofs_files, w->ext4_files, w->c1_attr_mask_hits,
                 w->c1_no_immutable_hits, w->c1_btime_hits, w->c1_ctime_live_hits,
                 w->c1_legacy_erofs_hits, w->c1_kasumi_ino_hits, w->c1_vdir_xattr_hits);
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
                          sum, w->c1_first_ev, raw[0] ? raw : NULL);
    } else if (w->erofs_files == 0) {
        hb_add_finding_ex(rep, "C1", "ksu_erofs_statx", "ksu_vfs",
                          "只读分区元数据属性与合成节点异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "No pure EROFS RO files scanned (device uses EXT4; 0 synthetic 0xC0000000 inodes)",
                          "EROFS-only rules skipped to guarantee 0 FP on EXT4 partitions",
                          raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "All %d pure EROFS files preserve 0x14 fs-attr-mask, IMMUTABLE, !BTIME & physical nid bounds",
                 w->erofs_files);
        hb_add_finding_ex(rep, "C1", "ksu_erofs_statx", "ksu_vfs",
                          "只读分区元数据属性与合成节点异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "verified (stx_attributes_mask & 0x100874)==0x14 + IMMUTABLE + !BTIME + ino<0xC0000000",
                          raw[0] ? raw : NULL);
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

    char raw[640] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"roDirs\":%d,\"cursorSigHits\":%d,\"doffOobHits\":%d,\"lexOrderHits\":%d,"
                 "\"nlinkMismatchHits\":%d,\"dinoMismatchHits\":%d,\"dpathLeakHits\":%d,"
                 "\"erofsAcctHits\":%d,\"direntEnoentHits\":%d,\"soterAppDirAnom\":%s}",
                 w->total_dirs, w->c3_cursor_sig_hits, w->c3_doff_oob_hits,
                 w->c3_lex_order_hits, w->c3_nlink_mismatch_hits,
                 w->c3_dino_mismatch_hits, w->c3_dpath_leak_hits,
                 w->c3_erofs_acct_hits, w->c3_dirent_enoent_hits,
                 w->c3_soter_app_dir_anom ? "true" : "false");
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
                          sum, w->c3_first_ev, raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "EROFS dirent invariants & O_PATH d_path intact across %d dirs / %d files",
                 w->total_dirs, w->total_files);
        hb_add_finding_ex(rep, "C3", "ksu_erofs_dirent", "ksu_vfs",
                          "只读目录物理布局与真实路径异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "d_off bounds, ASCII lex order, st_nlink==2+subdirs, d_ino==stx_ino & d_path OK",
                          raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [C5] Mount Matrix: Views + OEM Whitelist + DLKM + STATX_MNT_ID(_UNIQUE)
 * ============================================================================ */
static int is_mount_hole_noise_mp(const char *mp) {
    if (!mp) return 1;
    if (strncmp(mp, "/apex", 5) == 0) return 1;
    if (strncmp(mp, "/bootstrap-apex", 15) == 0) return 1;
    if (strncmp(mp, "/mnt/opex", 9) == 0) return 1;
    if (strncmp(mp, "/data", 5) == 0) return 1;
    if (strncmp(mp, "/my_", 4) == 0) return 1;
    if (strstr(mp, "overlay") != NULL) return 1;
    return 0;
}

void hb_probe_c5_mount_matrix(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_vfs_walk_t *w = &ctx->vfs;
    hb_native_report_t *rep = ctx->rep;

    int orphans = 0, holes = 0, ida_gaps_skipped = 0, dlkm_tampered = 0, ro_polluted = 0;
    int oem_legit_overlays = 0, soter_mount_anom = 0;
    char ev[350] = "";
    char hole_ev[160] = "";

    unsigned int data_maj = (unsigned int)major(snap->data_dev);
    unsigned int data_min = (unsigned int)minor(snap->data_dev);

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

        /* 2. Filtered RO mount_id gap telemetry ONLY (NEVER standalone verdict!):
         * Linux fs/namespace.c allocates mnt_id from a single global mnt_id_ida pool shared
         * across all namespaces; delayed_mntput() after force-stop or concurrent copy_mnt_ns()
         * naturally introduces non-contiguous mnt_id gaps anywhere in mountinfo.
         * Exempt whitelisted OEM overlays & strictly consecutive master:<N> propagation groups
         * to keep telemetry clean, while relying strictly on Tier-1 invariants for verdicts. */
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

        /* 3. DLKM integrity (/vendor_dlkm & /system_dlkm must be ro erofs/ext4 on dm- or mapper/) */
        if (strcmp(m->mp, "/vendor_dlkm") == 0 || strcmp(m->mp, "/system_dlkm") == 0) {
            int ok_fs  = (strcmp(m->fs_type, "erofs") == 0 || strcmp(m->fs_type, "ext4") == 0);
            int ok_src = (strncmp(m->source, "/dev/block/dm-", 14) == 0 ||
                          strncmp(m->source, "/dev/block/mapper/", 18) == 0);
            if (!ok_fs || !m->is_ro || !ok_src) {
                dlkm_tampered++;
                snprintf(ev, sizeof(ev), "DLKM tampered: %s fs=%s ro=%d src=%s",
                         m->mp, m->fs_type, m->is_ro, m->source);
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
                               strstr(m->mp, "/SoterService") != NULL);
            if (strstr(m->fs_type, "overlay") != NULL && !m->is_oem_legit_ovl) {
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
    int view_mismatch = (snap->mountinfo_lines > 0 && snap->mounts_lines > 0 &&
                         snap->mountinfo_lines != snap->mounts_lines);
    int statx_hidden = w->c5_hidden_dev_hits + w->c5_ghost_mntid_hits +
                       w->c5_mntid_32_64_split_hits + w->c5_starburst_dir_hits +
                       w->c5_hidden_mnt_root_hits;

    if (statx_hidden > 0 && ev[0] == '\0') snprintf(ev, sizeof(ev), "%s", w->c5_first_ev);
    if (mountstats_enoent && ev[0] == '\0') snprintf(ev, sizeof(ev), "mountstats open returned ENOENT(2) while mountinfo=%d", snap->mountinfo_lines);

    char esc_hole[224] = "";
    if (hole_ev[0]) hb_json_escape_str(hole_ev, esc_hole, sizeof(esc_hole));

    char raw[768] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"mountinfo\":%d,\"mounts\":%d,\"mountstats\":%d,\"mountstatsErrno\":%d,"
                 "\"orphans\":%d,\"holes\":%d,\"idaGapsSkipped\":%d,\"holeSample\":\"%s\","
                 "\"dlkmTampered\":%d,\"roPolluted\":%d,"
                 "\"soterMountAnom\":%s,\"oemLegitOverlays\":%d,\"statxUniqueSupported\":%s,"
                 "\"dataMntIdUnique\":%llu,\"lateMountInv\":%d,\"hiddenDev\":%d,\"ghostMntId\":%d,"
                 "\"split32vs64\":%d,\"starburstDirs\":%d,\"hiddenMntRoot\":%d}",
                 snap->mountinfo_lines, snap->mounts_lines, snap->mountstats_lines, snap->mountstats_errno,
                 orphans, holes, ida_gaps_skipped, esc_hole,
                 dlkm_tampered, ro_polluted,
                 soter_mount_anom ? "true" : "false", oem_legit_overlays,
                 w->c5_statx_unique_supported ? "true" : "false",
                 (unsigned long long)snap->data_mnt_id_unique, w->c5_late_mount_inv_hits,
                 w->c5_hidden_dev_hits, w->c5_ghost_mntid_hits,
                 w->c5_mntid_32_64_split_hits, w->c5_starburst_dir_hits, w->c5_hidden_mnt_root_hits);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (view_mismatch || mountstats_enoent || orphans > 0 || dlkm_tampered > 0 || ro_polluted > 0 ||
        statx_hidden > 0 || w->c5_late_mount_inv_hits > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Mount/statx matrix break: views=%d/%d(ms_err=%d) orph=%d dlkm=%d poll=%d statx_hid=%d late_inv=%d",
                 snap->mountinfo_lines, snap->mounts_lines, snap->mountstats_errno,
                 orphans, dlkm_tampered, ro_polluted, statx_hidden, w->c5_late_mount_inv_hits);
        hb_add_finding_ex(rep, "C5", "ksu_mount_topo", "ksu_vfs",
                          "挂载拓扑、挂载间隙与叠加挂载异常",
                          1, 65, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev[0] ? ev : "mount matrix contradiction", raw[0] ? raw : NULL);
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
                          clean_ev, raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [C6] Persistent Global Residue: debugfs(T1) + /proc|/sys tmpfs + Zygote maps + loop + CleanNs
 * ============================================================================ */
void hb_probe_c6_global_residue(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    int nonstd_debugfs = 0, proc_sys_tmpfs = 0, maps_ghost_dev = 0, clean_ns_anomaly = 0, extra_ext4_loops = 0;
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
        if (ev[0] == '\0') snprintf(ev, sizeof(ev), "root '/' lacks master:/shared: mount propagation (CleanNs/setns)");
    }

    /* 2. Zygote-inherited /proc/self/maps vs stat() ghost device split on RO partitions */
    unsigned int data_maj = (unsigned int)major(snap->data_dev);
    unsigned int data_min = (unsigned int)minor(snap->data_dev);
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

        if (strstr(v->path, "(deleted)") != NULL) {
            maps_ghost_dev++;
            if (ev[0] == '\0') snprintf(ev, sizeof(ev), "Zygote-inherited deleted RO VMA: %s", v->path);
            continue;
        }
        const hb_mnt_t *cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, v->path);
        if (cov && cov->is_oem_legit_ovl) continue;

        /* Check if VMA maps /data block device under a RO system path! */
        if (snap->data_dev != 0 && v->dev_major == data_maj && v->dev_minor == data_min) {
            maps_ghost_dev++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "Zygote VMA %s backed by /data dev=%u:%u",
                         v->path, v->dev_major, v->dev_minor);
            }
            continue;
        }
        /* Compare VMA (dev, ino) with current namespace stat() */
        hb_statx_t stx;
        if (hb_raw_statx(AT_FDCWD, v->path, 0, HB_STATX_BASIC_STATS, &stx) == 0) {
            if (stx.stx_dev_major != v->dev_major || stx.stx_dev_minor != v->dev_minor ||
                stx.stx_ino != v->inode) {
                /* Skip if underlying mount is overlay (overlay maps realfile inode) */
                if (!cov || strstr(cov->fs_type, "overlay") == NULL) {
                    maps_ghost_dev++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "Zygote maps split on %s: maps=%u:%u/%llu != disk=%u:%u/%llu",
                                 v->path, v->dev_major, v->dev_minor, (unsigned long long)v->inode,
                                 stx.stx_dev_major, stx.stx_dev_minor, (unsigned long long)stx.stx_ino);
                    }
                }
            }
        }
    }

    /* 2b. KSM-T5: Zygote-inherited zero-dirty RO VMA first-4KB <-> reopened disk pread64 content check.
     * Pierces Kasumi SPOOF + maps_rules (Zygote uid=0 is always VIEW; child SPOOF reopens stock EROFS). */
    int vma_content_checked = 0, vma_content_split = 0;
    size_t c6_pg = snap->page_size ? snap->page_size : 4096;
    if (snap->smaps_ok) {
        char last_cpath[256] = "";
        for (int i = 0; i < snap->vma_count && vma_content_checked < 32; i++) {
            const hb_vma_t *v = &snap->vmas[i];
            if (v->path[0] != '/' || !v->r || v->w || v->offset != 0) continue;
            if ((v->end - v->start) < c6_pg || (v->end - v->start) < 4096) continue;
            if (v->private_dirty_kb != 0 || v->shared_dirty_kb != 0 || v->anon_kb != 0) continue;
            if (strcmp(v->path, last_cpath) == 0) continue;
            if (strstr(v->path, "(deleted)") != NULL) continue;
            int is_ro_sys = (strncmp(v->path, "/system/", 8) == 0 || strncmp(v->path, "/vendor/", 8) == 0 ||
                             strncmp(v->path, "/product/", 9) == 0 || strncmp(v->path, "/system_ext/", 12) == 0 ||
                             strncmp(v->path, "/odm/", 5) == 0 || strncmp(v->path, "/my_", 4) == 0);
            if (!is_ro_sys) continue;
            const hb_mnt_t *cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, v->path);
            if (cov && (cov->is_oem_legit_ovl || strstr(cov->fs_type, "overlay") != NULL)) continue;
            unsigned char mc = 0;
            if (mincore((void *)v->start, c6_pg, &mc) != 0 || !(mc & 1)) continue;

            snprintf(last_cpath, sizeof(last_cpath), "%s", v->path);
            uint8_t mem_pg[4096], disk_pg[4096];
            if (hb_safe_copy_from_self((const void *)v->start, mem_pg, 4096) != 0) continue;
            long dfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)v->path,
                                       O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0, 0, 0);
            if (dfd < 0) continue;
            long pr = hb_raw_syscall6(__NR_pread64, dfd, (long)(uintptr_t)disk_pg, 4096, 0, 0, 0);
            hb_raw_syscall6(__NR_close, dfd, 0, 0, 0, 0, 0);
            if (pr != 4096) continue;
            vma_content_checked++;
            if (memcmp(mem_pg, disk_pg, 4096) != 0) {
                vma_content_split++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev),
                             "Zygote zero-dirty VMA page 0 != reopened disk pread64 on %s (SPOOF/maps_spoof split!)",
                             v->path);
                }
            }
        }
    }

    /* 3. /sys/fs/ext4/loop0..63 vs mountinfo diff (Tier 2 heuristic; 0 FP on APEX/OPEX)
     * Guard against SELinux blocking /sys/fs/ext4 directory traversal (where EVERY path returns EACCES!):
     * only treat EACCES as existence if a guaranteed-nonexistent sibling returns ENOENT. */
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

    char raw[576] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"nonStdDebugfs\":%d,\"procSysTmpfs\":%d,\"mapsGhostDev\":%d,"
                 "\"vmaContentChecked\":%d,\"vmaContentSplit\":%d,"
                 "\"cleanNsAnomaly\":%d,\"extraExt4Loops\":%d}",
                 nonstd_debugfs, proc_sys_tmpfs, maps_ghost_dev,
                 vma_content_checked, vma_content_split,
                 clean_ns_anomaly, extra_ext4_loops);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (nonstd_debugfs > 0 || proc_sys_tmpfs > 0 || maps_ghost_dev > 0 || vma_content_split > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Persistent global residue: nonstd_debugfs=%d proc/sys_tmpfs=%d maps_ghost=%d vma_split=%d",
                 nonstd_debugfs, proc_sys_tmpfs, maps_ghost_dev, vma_content_split);
        hb_add_finding_ex(rep, "C6", "ksu_global_residue", "ksu_vfs",
                          "全局异常挂载残留与预加载页内容异常",
                          1, 60, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw[0] ? raw : NULL);
    } else if (clean_ns_anomaly > 0 || extra_ext4_loops > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Global namespace/loop heuristic: clean_ns=%d unmounted_ext4_loops=%d",
                 clean_ns_anomaly, extra_ext4_loops);
        hb_add_finding_ex(rep, "C6", "ksu_global_residue", "ksu_vfs",
                          "全局异常挂载残留与预加载页内容异常",
                          2, 20, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_SUSPICIOUS,
                          sum, ev[0] ? ev : "unlisted /sys/fs/ext4/loop* node(s)",
                          raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "No debugfs, /proc|/sys tmpfs masks, maps ghost, or Zygote zero-dirty VMA splits (%d VMAs verified)",
                 vma_content_checked);
        hb_add_finding_ex(rep, "C6", "ksu_global_residue", "ksu_vfs",
                          "全局异常挂载残留与预加载页内容异常",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN,
                          sum, "root propagation, ext4 loops & Zygote zero-dirty page-0 pread64 intact",
                          raw[0] ? raw : NULL);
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
    char raw[384] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"filesChecked\":%d,\"mntIdMismatch\":%d,\"inoMismatch\":%d,\"fsidMismatch\":%d}",
                 w->c7_files_checked, w->c7_mntid_mismatch_hits,
                 w->c7_ino_mismatch_hits, w->c7_fsid_mismatch_hits);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (w->c7_files_checked == 0) {
        hb_add_finding_ex(rep, "C7", "ksu_fdinfo_oracle", "ksu_vfs",
                          "句柄挂载标识与文件系统元数据一致性",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "No /proc/self/fdinfo entries readable for RO O_PATH samples",
                          "gracefully skipped (fdinfo unavailable or 0 RO files scanned)",
                          raw[0] ? raw : NULL);
    } else if (hits > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "O_PATH fdinfo/fstatfs oracle break: mnt_id=%d ino=%d fsid=%d (%d RO files)",
                 w->c7_mntid_mismatch_hits, w->c7_ino_mismatch_hits,
                 w->c7_fsid_mismatch_hits, w->c7_files_checked);
        hb_add_finding_ex(rep, "C7", "ksu_fdinfo_oracle", "ksu_vfs",
                          "句柄挂载标识与文件系统元数据一致性",
                          1, 65, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, w->c7_first_ev, raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "All %d RO O_PATH fdinfo mnt_id/ino & fstatfs f_fsid match statx & mountinfo",
                 w->c7_files_checked);
        hb_add_finding_ex(rep, "C7", "ksu_fdinfo_oracle", "ksu_vfs",
                          "句柄挂载标识与文件系统元数据一致性",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "verified /proc/self/fdinfo mnt_id & ino == statx == fstatfs(O_PATH)",
                          raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [C8] KSM-T1: Kasumi SPOOF-Piercing Directory lseek(SEEK_END/12) + Linear d_off Oracle
 * Pierces KASUMI_POLICY_SCOPE_SPOOF unconditionally (kasumi_fop_override.c:568,756 &
 * kasumi_dir_view.c:366,444,790-837) — fires even under KSU umount / APatch exclude!
 * ============================================================================ */
void hb_probe_c8_kasumi_dir_lseek(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    static const char *const k_dirs[] = {
        "/", "/system", "/system/bin", "/system/etc", "/system/etc/security",
        "/system/etc/security/cacerts", "/system/etc/selinux", "/system/framework",
        "/system/lib64", "/system/fonts", "/system/app", "/system/priv-app",
        "/vendor", "/vendor/bin", "/vendor/etc", "/vendor/lib64", "/vendor/etc/vintf",
        "/product", "/product/etc", "/product/overlay", "/product/priv-app",
        "/system_ext", "/system_ext/etc", "/odm/etc"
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

        long dfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)dir,
                                   O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
        if (dfd < 0) continue;

        struct statfs sfs;
        struct stat st;
        if (fstatfs((int)dfd, &sfs) != 0 || fstat((int)dfd, &st) != 0 ||
            (unsigned long)sfs.f_type == TMPFS_MAGIC) {
            hb_raw_syscall6(__NR_close, dfd, 0, 0, 0, 0, 0);
            continue;
        }

        dirs_checked++;
        int is_oem_ovl = (cov && (cov->is_oem_legit_ovl || strstr(cov->fs_type, "overlay") != NULL));
        int is_erofs = ((unsigned long)sfs.f_type == EROFS_SUPER_MAGIC_V1);
        int is_ext4  = ((unsigned long)sfs.f_type == EXT4_SUPER_MAGIC);
        int is_f2fs  = ((unsigned long)sfs.f_type == F2FS_SUPER_MAGIC);

        /* A1 (All RO FS): 3 consecutive lseek(fd, 0, SEEK_END) MUST be idempotent.
         * Kasumi kasumi_dir_view_llseek allocates next_cookie++ on every non-SEEK_SET -> 1, 2, 3! */
        long r1 = hb_raw_syscall6(__NR_lseek, dfd, 0, SEEK_END, 0, 0, 0);
        long r2 = hb_raw_syscall6(__NR_lseek, dfd, 0, SEEK_END, 0, 0, 0);
        long r3 = hb_raw_syscall6(__NR_lseek, dfd, 0, SEEK_END, 0, 0, 0);
        if (r1 > 0 && r2 == r1 + 1 && r3 == r2 + 1) {
            a1_seek_end_hits++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev),
                         "%s: lseek(0,SEEK_END) non-idempotent %ld->%ld->%ld (virtual dir cookie drift)",
                         dir, r1, r2, r3);
            }
        }

        /* A2 (Pure EROFS/EXT4/F2FS, st_size>=24): Fresh dirfd lseek(12, SEEK_SET) MUST return 12,
         * NOT -EINVAL (Kasumi kasumi_dir_cookie_find(state, 12)==NULL -> -EINVAL)! */
        if (!is_oem_ovl && (is_erofs || is_ext4 || is_f2fs) && st.st_size >= 24) {
            long dfd2 = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)dir,
                                        O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
            if (dfd2 >= 0) {
                long s12 = hb_raw_syscall6(__NR_lseek, dfd2, 12, SEEK_SET, 0, 0, 0);
                hb_raw_syscall6(__NR_close, dfd2, 0, 0, 0, 0, 0);
                if (s12 == -EINVAL) {
                    a2_seek12_einval_hits++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev),
                                 "%s: fresh dirfd lseek(12,SEEK_SET)==-EINVAL (f_type=0x%lx sz=%lld)",
                                 dir, (unsigned long)sfs.f_type, (long long)st.st_size);
                    }
                }
            }
        }

        /* A3 (Strict EROFS/EXT4 ONLY — NEVER F2FS!): getdents64 d_off == 1, 2, 3, 4 monotonic +1 */
        if (!is_oem_ovl && (is_erofs || is_ext4)) {
            if (hb_raw_syscall6(__NR_lseek, dfd, 0, SEEK_SET, 0, 0, 0) == 0) {
                char dbuf[4096];
                long nr = hb_raw_syscall6(__NR_getdents64, dfd, (long)(uintptr_t)dbuf, sizeof(dbuf), 0, 0, 0);
                int64_t offs[6] = { 0 };
                int cnt = 0;
                for (long pos = 0; pos < nr && cnt < 6; ) {
                    const hb_dirent64_t *de = (const hb_dirent64_t *)(dbuf + pos);
                    if (de->d_reclen == 0 || pos + de->d_reclen > nr) break;
                    pos += de->d_reclen;
                    offs[cnt++] = de->d_off;
                }
                if (cnt >= 4 && offs[0] == 1 && offs[1] == 2 && offs[2] == 3 && offs[3] == 4) {
                    a3_linear_doff_hits++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev),
                                 "%s: getdents64 linear +1 d_off=[%lld,%lld,%lld,%lld] on f_type=0x%lx",
                                 dir, (long long)offs[0], (long long)offs[1],
                                 (long long)offs[2], (long long)offs[3], (unsigned long)sfs.f_type);
                    }
                }
            }
        }

        hb_raw_syscall6(__NR_close, dfd, 0, 0, 0, 0, 0);
    }

    int hits = a1_seek_end_hits + a2_seek12_einval_hits + a3_linear_doff_hits;
    char raw[384] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"dirsChecked\":%d,\"seekEndHits\":%d,\"seek12EinvalHits\":%d,\"linearDoffHits\":%d}",
                 dirs_checked, a1_seek_end_hits, a2_seek12_einval_hits, a3_linear_doff_hits);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (dirs_checked == 0) {
        hb_add_finding_ex(rep, "C8", "kasumi_dir_lseek", "ksu_vfs",
                          "只读目录定位幂等性与游标序列异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "No readable RO system directories available for C8",
                          "skipped cleanly", raw[0] ? raw : NULL);
    } else if (hits > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "RO directory seek/cursor anomaly: seek_end=%d seek12=%d linear_doff=%d (%d dirs)",
                 a1_seek_end_hits, a2_seek12_einval_hits, a3_linear_doff_hits, dirs_checked);
        hb_add_finding_ex(rep, "C8", "kasumi_dir_lseek", "ksu_vfs",
                          "只读目录定位幂等性与游标序列异常",
                          1, 70, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "All %d RO parent dirs preserve POSIX SEEK_END idempotency, lseek(12) & native d_off",
                 dirs_checked);
        hb_add_finding_ex(rep, "C8", "kasumi_dir_lseek", "ksu_vfs",
                          "只读目录定位幂等性与游标序列异常",
                          1, 0, 1, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "0 SEEK_END cookie drifts, 0 lseek(12)==-EINVAL, 0 linear +1 d_off sequences",
                          raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [C9] KSM-T4: Kasumi inotify_add_watch + /proc/self/fdinfo/<ifd> Oracle
 * Detects backing /data sdev:ino projection (kasumi_notify_view.c:180-238),
 * stripped fhandle-bytes (kasumi_vnode_handle.c:54-69), synthetic 0xC0000000 ino,
 * and -EOPNOTSUPP on overridden virtual directories (both EROFS & EXT4!).
 * ============================================================================ */
static int probe_single_inotify_fdinfo(
    const char *path,
    uint64_t *out_ino,
    uint32_t *out_sdev,
    int *out_has_fhandle,
    int *out_wd_err
) {
    *out_ino = 0;
    *out_sdev = 0;
    *out_has_fhandle = 0;
    *out_wd_err = 0;

    long ifd = hb_raw_syscall6(__NR_inotify_init1, IN_CLOEXEC, 0, 0, 0, 0, 0);
    if (ifd < 0) {
        *out_wd_err = (int)(-ifd);
        return -1;
    }
    long wd = hb_raw_syscall6(__NR_inotify_add_watch, ifd, (long)(uintptr_t)path,
                              IN_ATTRIB | IN_DONT_FOLLOW, 0, 0, 0);
    if (wd < 0) {
        *out_wd_err = (int)(-wd);
        hb_raw_syscall6(__NR_close, ifd, 0, 0, 0, 0, 0);
        return -1;
    }

    char fdi_path[64], fdi_buf[1024];
    snprintf(fdi_path, sizeof(fdi_path), "/proc/self/fdinfo/%ld", ifd);
    long rfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)fdi_path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    int parsed = 0;
    if (rfd >= 0) {
        long nr = hb_raw_syscall6(__NR_read, rfd, (long)(uintptr_t)fdi_buf, sizeof(fdi_buf) - 1, 0, 0, 0);
        hb_raw_syscall6(__NR_close, rfd, 0, 0, 0, 0, 0);
        if (nr > 0) {
            fdi_buf[nr] = '\0';
            char *line = fdi_buf;
            while (line && *line) {
                char *nl = strchr(line, '\n');
                if (nl) *nl = '\0';
                if (strncmp(line, "inotify ", 8) == 0) {
                    unsigned int wd_hex = 0, sdev_hex = 0;
                    unsigned long long ino_hex = 0;
                    if (sscanf(line, "inotify wd:%x ino:%llx sdev:%x", &wd_hex, &ino_hex, &sdev_hex) == 3) {
                        *out_ino = (uint64_t)ino_hex;
                        *out_sdev = (uint32_t)sdev_hex;
                        *out_has_fhandle = (strstr(line, "fhandle-bytes:") != NULL) ? 1 : 0;
                        parsed = 1;
                    }
                    break;
                }
                line = nl ? (nl + 1) : NULL;
            }
        }
    }
    hb_raw_syscall6(__NR_close, ifd, 0, 0, 0, 0, 0);
    return parsed ? 0 : -2;
}

void hb_probe_c9_kasumi_inotify_fdinfo(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_vfs_walk_t *w = &ctx->vfs;
    hb_native_report_t *rep = ctx->rep;

    /* 1. Self-calibrate per-superblock fhandle-bytes baseline on clean system anchors */
    static const char *const k_anchors[] = {
        "/system/bin/app_process64", "/system/lib64/libc.so", "/system/etc",
        "/vendor/etc", "/product/etc", "/system_ext/etc"
    };
    uint32_t base_sdev[8];
    int base_has_fh[8];
    int base_cnt = 0;

    for (size_t i = 0; i < sizeof(k_anchors) / sizeof(k_anchors[0]) && base_cnt < 8; i++) {
        const hb_mnt_t *cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, k_anchors[i]);
        if (cov && (cov->is_oem_legit_ovl || strstr(cov->fs_type, "overlay") != NULL)) continue;
        hb_statx_t stx;
        if (hb_raw_statx(AT_FDCWD, k_anchors[i], AT_SYMLINK_NOFOLLOW, HB_STATX_BASIC_STATS, &stx) != 0) continue;
        if (S_ISLNK(stx.stx_mode)) continue;
        uint32_t exp_sdev = (stx.stx_dev_major << 20) | stx.stx_dev_minor;
        int seen = 0;
        for (int b = 0; b < base_cnt; b++) if (base_sdev[b] == exp_sdev) { seen = 1; break; }
        if (seen) continue;
        uint64_t f_ino = 0;
        uint32_t f_sdev = 0;
        int f_fh = 0, werr = 0;
        if (probe_single_inotify_fdinfo(k_anchors[i], &f_ino, &f_sdev, &f_fh, &werr) == 0 &&
            f_sdev == exp_sdev && f_ino == stx.stx_ino) {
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
        for (int k = 0; k < tcnt; k++) if (strcmp(targets[k], w->c2_candidates[i]) == 0) { dup = 1; break; }
        if (!dup) snprintf(targets[tcnt++], sizeof(targets[0]), "%s", w->c2_candidates[i]);
    }
    static const char *const k_extra[] = {
        "/system/bin/app_process64", "/system/lib64/libc.so", "/system/lib64/libart.so",
        "/system/lib64/libandroid_runtime.so", "/system/framework/framework.jar",
        "/system/fonts/Roboto-Regular.ttf", "/system/build.prop", "/vendor/build.prop",
        "/system/etc", "/vendor/etc", "/product/etc", "/system/bin", "/system/lib64", "/odm/etc"
    };
    for (size_t i = 0; i < sizeof(k_extra) / sizeof(k_extra[0]) && tcnt < 32; i++) {
        int dup = 0;
        for (int k = 0; k < tcnt; k++) if (strcmp(targets[k], k_extra[i]) == 0) { dup = 1; break; }
        if (!dup) snprintf(targets[tcnt++], sizeof(targets[0]), "%s", k_extra[i]);
    }

    int watched = 0, sdev_ino_split = 0, fhandle_missing = 0, ksm_ino_hits = 0, eopnotsupp_hits = 0;
    char ev[350] = "";

    for (int i = 0; i < tcnt; i++) {
        const char *p = targets[i];
        const hb_mnt_t *cov = hb_find_covering_mount(snap->mnts, snap->mnt_count, p);
        if (!cov || !cov->is_ro || cov->is_oem_legit_ovl || strstr(cov->fs_type, "overlay") != NULL) continue;
        if (strcmp(cov->fs_type, "erofs") != 0 && strcmp(cov->fs_type, "ext4") != 0) continue;

        hb_statx_t stx;
        struct statfs sfs;
        if (hb_raw_statx(AT_FDCWD, p, AT_SYMLINK_NOFOLLOW, HB_STATX_BASIC_STATS, &stx) != 0) continue;
        if (S_ISLNK(stx.stx_mode)) continue;
        if (statfs(p, &sfs) != 0) continue;
        if ((unsigned long)sfs.f_type != EROFS_SUPER_MAGIC_V1 && (unsigned long)sfs.f_type != EXT4_SUPER_MAGIC) continue;
        /* Also resolve canonical path via O_PATH so parent symlinks (e.g. /odm -> /vendor/odm)
         * pointing onto a legitimate OEM read-only overlay are properly excluded. */
        long pfd_chk = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)p,
                                       O_PATH | O_NOFOLLOW | O_CLOEXEC, 0, 0, 0);
        if (pfd_chk >= 0) {
            char fdp[64], realp[256];
            snprintf(fdp, sizeof(fdp), "/proc/self/fd/%ld", pfd_chk);
            long rlen = hb_raw_syscall6(__NR_readlinkat, AT_FDCWD, (long)(uintptr_t)fdp,
                                        (long)(uintptr_t)realp, sizeof(realp) - 1, 0, 0);
            hb_raw_syscall6(__NR_close, pfd_chk, 0, 0, 0, 0, 0);
            if (rlen > 0) {
                realp[rlen] = '\0';
                const hb_mnt_t *cov_real = hb_find_covering_mount(snap->mnts, snap->mnt_count, realp);
                if (cov_real && (cov_real->is_oem_legit_ovl || strstr(cov_real->fs_type, "overlay") != NULL)) {
                    continue;
                }
            }
        }

        uint32_t exp_sdev = (stx.stx_dev_major << 20) | stx.stx_dev_minor;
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
        if (f_sdev != exp_sdev || f_ino != stx.stx_ino) {
            sdev_ino_split++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev),
                         "%s: inotify fdinfo(sdev=0x%x ino=0x%llx) != statx(sdev=0x%x ino=0x%llx)",
                         p, f_sdev, (unsigned long long)f_ino, exp_sdev, (unsigned long long)stx.stx_ino);
            }
        }
        if (f_ino >= 0xC0000000ULL && f_ino < 0xFFFFFF00ULL) {
            int oob = 0;
            if ((unsigned long)sfs.f_type == EROFS_SUPER_MAGIC_V1 && sfs.f_blocks > 0 && sfs.f_bsize >= 4096) {
                oob = (f_ino >= ((uint64_t)sfs.f_blocks * (uint64_t)sfs.f_bsize) / 16ULL);
            } else if ((unsigned long)sfs.f_type == EXT4_SUPER_MAGIC && sfs.f_files > 0) {
                oob = (f_ino > (uint64_t)sfs.f_files);
            }
            if (oob) {
                ksm_ino_hits++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev), "%s: inotify fdinfo synthetic ino=0x%llx", p, (unsigned long long)f_ino);
                }
            }
        }
        if (sdev_has_fh_base == 1 && f_fh == 0) {
            fhandle_missing++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev),
                         "%s: inotify fdinfo missing fhandle-bytes on exportfs-verified sdev=0x%x (ino=0x%llx)",
                         p, exp_sdev, (unsigned long long)f_ino);
            }
        }
    }

    int hits = sdev_ino_split + fhandle_missing + ksm_ino_hits + eopnotsupp_hits;
    char raw[420] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"baseSuperblocks\":%d,\"watched\":%d,\"sdevInoSplit\":%d,"
                 "\"fhandleMissing\":%d,\"ksmInoHits\":%d,\"eopnotsuppHits\":%d}",
                 base_cnt, watched, sdev_ino_split, fhandle_missing, ksm_ino_hits, eopnotsupp_hits);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (watched == 0 && eopnotsupp_hits == 0) {
        hb_add_finding_ex(rep, "C9", "kasumi_inotify_fdinfo", "ksu_vfs",
                          "文件事件监控底层设备号与句柄异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_UNAVAILABLE,
                          "inotify_add_watch / fdinfo unavailable on RO partitions in this sandbox",
                          "0 RO targets watched (gracefully skipped)", raw[0] ? raw : NULL);
    } else if (hits > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "inotify fdinfo anomaly: sdev_ino=%d no_fhandle=%d synth_ino=%d eopnotsupp=%d (%d watched)",
                 sdev_ino_split, fhandle_missing, ksm_ino_hits, eopnotsupp_hits, watched);
        hb_add_finding_ex(rep, "C9", "kasumi_inotify_fdinfo", "ksu_vfs",
                          "文件事件监控底层设备号与句柄异常",
                          1, 65, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "All %d RO inotify watches match statx sdev/ino & preserve exportfs fhandle-bytes (%d sbs)",
                 watched, base_cnt);
        hb_add_finding_ex(rep, "C9", "kasumi_inotify_fdinfo", "ksu_vfs",
                          "文件事件监控底层设备号与句柄异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "verified inotify fdinfo sdev==MKDEV(maj,min), ino==stx_ino & fhandle-bytes intact",
                          raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [C2] Phase 3B Disposable fork() Child: mmap()->maps + mincore + faccessat(W_OK)
 * ============================================================================ */
typedef struct {
    int checked;
    int w_ok_eacces;
    int mmap_dev_ino_split;
    int mmap_mincore_hole;
    int fstatfs_mismatch;
    int xattr_mismatch;
    char first_ev[340];
} c2_child_res_t;

void hb_probe_c2_vfs_mmap_w_ok(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_vfs_walk_t *w = &ctx->vfs;
    hb_native_report_t *rep = ctx->rep;
    size_t pg = ctx->snap.page_size ? ctx->snap.page_size : 4096;

    if (w->c2_cand_count == 0) {
        hb_add_finding_ex(rep, "C2", "ksu_vfs_mmap_w_ok", "ksu_vfs",
                          "隔离子进程只读映射与写权限异常",
                          1, 0, 3, HB_ISO_FORK, hb_monotonic_us() - t0,
                          HB_VERDICT_UNAVAILABLE, "No RO candidate files collected for C2",
                          "Phase 1 produced 0 readable RO samples", NULL);
        return;
    }

    c2_child_res_t *shm = (c2_child_res_t *)mmap(NULL, pg, PROT_READ | PROT_WRITE,
                                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shm == MAP_FAILED) return;
    memset(shm, 0, sizeof(*shm));

    /* Pre-allocate maps read buffer BEFORE fork() so child NEVER calls malloc/realloc/free! */
    const size_t maps_cap = 1024 * 1024;
    char *maps_buf = (char *)mmap(NULL, maps_cap, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (maps_buf == MAP_FAILED) {
        munmap(shm, pg);
        return;
    }

    pid_t pid = fork();
    if (pid == 0) {
        for (int i = 0; i < w->c2_cand_count; i++) {
            const char *path = w->c2_candidates[i];
            shm->checked++;

            /* 1. faccessat(W_OK) error-precedence oracle: RO partition MUST return -EROFS (-30)! */
            long wr = hb_raw_syscall6(__NR_faccessat, AT_FDCWD, (long)(uintptr_t)path, W_OK, 0, 0, 0);
            if (wr == -EACCES || wr == 0) {
                shm->w_ok_eacces++;
                if (shm->first_ev[0] == '\0') {
                    snprintf(shm->first_ev, sizeof(shm->first_ev),
                             "faccessat(W_OK, %s)=%ld (exp -EROFS/-30; redirected to writable FS!)",
                             path, wr);
                }
            }

            /* 2. open(O_RDONLY) + fstatfs + lgetxattr vs fgetxattr + mmap() -> child /proc/self/maps */
            long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)path,
                                      O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0, 0, 0);
            if (fd < 0) continue;

            struct statfs fsfs;
            if (fstatfs((int)fd, &fsfs) == 0) {
                if (w->c2_cand_is_erofs[i] && (unsigned long)fsfs.f_type != EROFS_SUPER_MAGIC_V1) {
                    shm->fstatfs_mismatch++;
                    if (shm->first_ev[0] == '\0') {
                        snprintf(shm->first_ev, sizeof(shm->first_ev),
                                 "fstatfs(%s) f_type=0x%lx != EROFS", path, (unsigned long)fsfs.f_type);
                    }
                }
                if (!(fsfs.f_flags & ST_RDONLY)) {
                    shm->fstatfs_mismatch++;
                    if (shm->first_ev[0] == '\0') {
                        snprintf(shm->first_ev, sizeof(shm->first_ev),
                                 "fstatfs(%s) missing ST_RDONLY!", path);
                    }
                }
            }

            /* lgetxattr vs fgetxattr (security.selinux ONLY; ignore Samsung security.five/proca!) */
            char lx[128] = "", fx[128] = "";
            long lxl = hb_raw_syscall6(__NR_lgetxattr, (long)(uintptr_t)path,
                                       (long)(uintptr_t)"security.selinux", (long)(uintptr_t)lx, sizeof(lx) - 1, 0, 0);
            long fxl = hb_raw_syscall6(__NR_fgetxattr, fd, (long)(uintptr_t)"security.selinux",
                                       (long)(uintptr_t)fx, sizeof(fx) - 1, 0, 0);
            if (lxl > 0 && fxl > 0) {
                lx[lxl] = '\0'; fx[fxl] = '\0';
                if (strcmp(lx, fx) != 0) {
                    shm->xattr_mismatch++;
                    if (shm->first_ev[0] == '\0') {
                        snprintf(shm->first_ev, sizeof(shm->first_ev),
                                 "%s: lgetxattr='%s' != fgetxattr='%s'", path, lx, fx);
                    }
                }
            }

            /* Check flistxattr for leaked *.overlay.* xattr on pure EROFS */
            if (w->c2_cand_is_erofs[i]) {
                char xlist[512];
                long xll = hb_raw_syscall6(__NR_flistxattr, fd, (long)(uintptr_t)xlist, sizeof(xlist) - 1, 0, 0, 0);
                if (xll > 0) {
                    for (long k = 0; k < xll; ) {
                        const char *xn = xlist + k;
                        if (strstr(xn, ".overlay.") != NULL) {
                            shm->xattr_mismatch++;
                            if (shm->first_ev[0] == '\0') {
                                snprintf(shm->first_ev, sizeof(shm->first_ev),
                                         "%s: leaked overlay xattr '%s' on EROFS", path, xn);
                            }
                            break;
                        }
                        k += (long)strlen(xn) + 1;
                    }
                }
            }

            /* Active mmap(PROT_READ) inside child -> parse child /proc/self/maps + mincore */
            void *p = mmap(NULL, pg, PROT_READ, MAP_PRIVATE, (int)fd, 0);
            if (p != MAP_FAILED) {
                unsigned char mc = 0;
                int mc_rc = mincore(p, pg, &mc);

                int found_vma = 0;
                long mfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)"/proc/self/maps",
                                           O_RDONLY | O_CLOEXEC, 0, 0, 0);
                if (mfd >= 0) {
                    size_t mlen = 0;
                    while (mlen + 1 < maps_cap) {
                        long mr = hb_raw_syscall6(__NR_read, mfd, (long)(uintptr_t)(maps_buf + mlen),
                                                  (long)(maps_cap - 1 - mlen), 0, 0, 0);
                        if (mr == -EINTR) continue;
                        if (mr <= 0) break;
                        mlen += (size_t)mr;
                    }
                    hb_raw_syscall6(__NR_close, mfd, 0, 0, 0, 0, 0);
                    maps_buf[mlen] = '\0';

                    uintptr_t target_addr = (uintptr_t)p;
                    char *line = maps_buf;
                    while (line && *line) {
                        char *nl = strchr(line, '\n');
                        if (nl) *nl = '\0';
                        unsigned long long s = 0, e = 0, off = 0, ino = 0;
                        unsigned int dmaj = 0, dmin = 0;
                        char perm[8] = "", mpath[256] = "";
                        int m = sscanf(line, "%llx-%llx %7s %llx %x:%x %llu %255[^\n]",
                                       &s, &e, perm, &off, &dmaj, &dmin, &ino, mpath);
                        if (m >= 7 && target_addr >= (uintptr_t)s && target_addr < (uintptr_t)e) {
                            found_vma = 1;
                            char *mp = mpath;
                            while (*mp == ' ' || *mp == '\t') mp++;
                            if (dmaj != w->c2_cand_major[i] || dmin != w->c2_cand_minor[i] ||
                                ino != w->c2_cand_ino[i] || (m >= 8 && strcmp(mp, path) != 0)) {
                                shm->mmap_dev_ino_split++;
                                if (shm->first_ev[0] == '\0') {
                                    snprintf(shm->first_ev, sizeof(shm->first_ev),
                                             "mmap %s: maps=(%u:%u ino=%llu '%s') != statx=(%u:%u ino=%llu)",
                                             path, dmaj, dmin, (unsigned long long)ino, mp,
                                             w->c2_cand_major[i], w->c2_cand_minor[i],
                                             (unsigned long long)w->c2_cand_ino[i]);
                                }
                            }
                            break;
                        }
                        line = nl ? (nl + 1) : NULL;
                    }
                }

                if (mc_rc == 0 && !found_vma) {
                    shm->mmap_mincore_hole++;
                    if (shm->first_ev[0] == '\0') {
                        snprintf(shm->first_ev, sizeof(shm->first_ev),
                                 "maps hiding hole on %s: mincore==0 yet VMA absent in /proc/self/maps", path);
                    }
                }
                munmap(p, pg);
            }
            hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
        }
        hb_raw_syscall6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
        __builtin_unreachable();
    } else if (pid > 0) {
        int wst = 0;
        while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {}
    }

    int total_hits = shm->w_ok_eacces + shm->mmap_dev_ino_split + shm->mmap_mincore_hole +
                     shm->fstatfs_mismatch + shm->xattr_mismatch;
    rep->mmap_w_ok_hits = total_hits;

    char raw[512] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"samplesChecked\":%d,\"wOkEacces\":%d,\"mmapDevInoSplit\":%d,"
                 "\"mmapMincoreHole\":%d,\"fstatfsMismatch\":%d,\"xattrMismatch\":%d}",
                 shm->checked, shm->w_ok_eacces, shm->mmap_dev_ino_split,
                 shm->mmap_mincore_hole, shm->fstatfs_mismatch, shm->xattr_mismatch);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (total_hits > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Isolated mmap/W_OK break: W_OK=%d mmap_split=%d mincore_hole=%d fstatfs=%d xattr=%d",
                 shm->w_ok_eacces, shm->mmap_dev_ino_split, shm->mmap_mincore_hole,
                 shm->fstatfs_mismatch, shm->xattr_mismatch);
        hb_add_finding_ex(rep, "C2", "ksu_vfs_mmap_w_ok", "ksu_vfs",
                          "隔离子进程只读映射与写权限异常",
                          1, 65, 3, HB_ISO_FORK, dur, HB_VERDICT_DETECTED,
                          sum, shm->first_ev, raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "%d RO samples verified in isolated fork() child (W_OK=-EROFS, mmap/maps/xattr intact)",
                 shm->checked);
        hb_add_finding_ex(rep, "C2", "ksu_vfs_mmap_w_ok", "ksu_vfs",
                          "隔离子进程只读映射与写权限异常",
                          1, 0, 3, HB_ISO_FORK, dur, HB_VERDICT_CLEAN, sum,
                          "zero parent maps pollution; all samples matched EROFS/statx invariants",
                          raw[0] ? raw : NULL);
    }
    munmap(maps_buf, maps_cap);
    munmap(shm, pg);
}

/* ============================================================================
 * [C4] renameat2(276) Cross-vfsmount Oracle + tmpfs Skeleton + Ext Storage Isolation
 * ============================================================================ */
void hb_probe_c4_renameat2_tmpfs(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_vfs_walk_t *w = &ctx->vfs;
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    int exdev_hits = 0, writable_hits = 0, pairs_tested = 0;
    int ext_storage_tmpfs = 0;
    char ev[350] = "";

    /* 1. renameat2(276) cross-directory (-EXDEV vs -EROFS) & same-directory RO oracle */
    for (int i = 0; i < w->c4_pair_count; i++) {
        char a[320], b[320], c_a[320], c_b[320];
        snprintf(a, sizeof(a), "%s/._hb_r_a", w->c4_children[i]);
        snprintf(b, sizeof(b), "%s/._hb_r_b", w->c4_parents[i]);
        snprintf(c_a, sizeof(c_a), "%s/._hb_r_c", w->c4_children[i]);
        snprintf(c_b, sizeof(c_b), "%s/._hb_r_d", w->c4_children[i]);

        long r_cross = hb_raw_syscall6(__NR_renameat2, AT_FDCWD, (long)(uintptr_t)a,
                                       AT_FDCWD, (long)(uintptr_t)b, 0, 0);
        long r_same  = hb_raw_syscall6(__NR_renameat2, AT_FDCWD, (long)(uintptr_t)c_a,
                                       AT_FDCWD, (long)(uintptr_t)c_b, 0, 0);
        pairs_tested++;

        if (r_cross == -EXDEV) {
            exdev_hits++;
            if (ev[0] == '\0') {
                snprintf(ev, sizeof(ev), "renameat2(%s -> %s) returned -EXDEV(-18) instead of -EROFS(-30)",
                         w->c4_children[i], w->c4_parents[i]);
            }
        }
        if (r_same != -EROFS && r_same != -EXDEV && r_same != -ENOSYS) {
            /* Note: only flag if cross also wasn't EACCES due to directory traversal block */
            if (r_same == -ENOENT) {
                writable_hits++;
                if (ev[0] == '\0') {
                    snprintf(ev, sizeof(ev), "renameat2 same-dir %s returned -ENOENT(-2) (writable mount!)",
                             w->c4_children[i]);
                }
            }
        }
    }

    /* 2. External storage Android/{data,obb} tmpfs isolation (HMA Propless/Vold; exempt GrapheneOS/CalyxOS) */
    char flavor[PROP_VALUE_MAX] = "", disp[PROP_VALUE_MAX] = "";
    __system_property_get("ro.build.flavor", flavor);
    __system_property_get("ro.build.display.id", disp);
    int is_privacy_rom = (strcasestr(flavor, "graphene") != NULL || strcasestr(disp, "graphene") != NULL ||
                          strcasestr(flavor, "calyx") != NULL || strcasestr(disp, "calyx") != NULL);

    if (!is_privacy_rom) {
        for (int i = 0; i < snap->mnt_count; i++) {
            const hb_mnt_t *m = &snap->mnts[i];
            if (strcmp(m->fs_type, "tmpfs") == 0 &&
                (strstr(m->mp, "/Android/data") != NULL || strstr(m->mp, "/Android/obb") != NULL)) {
                ext_storage_tmpfs++;
                if (ev[0] == '\0') snprintf(ev, sizeof(ev), "external storage tmpfs isolation at %s", m->mp);
            }
        }
    }

    int skel_hits = w->c4_tmpfs_skeleton_hits;
    if (skel_hits > 0 && ev[0] == '\0') snprintf(ev, sizeof(ev), "%s", w->c4_skel_ev);

    rep->renameat2_hits = exdev_hits + writable_hits + skel_hits;

    char raw[512] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"pairsTested\":%d,\"exdevHits\":%d,\"writableHits\":%d,"
                 "\"tmpfsSkeletonHits\":%d,\"extStorageTmpfs\":%d,\"privacyRom\":%s}",
                 pairs_tested, exdev_hits, writable_hits, skel_hits,
                 ext_storage_tmpfs, is_privacy_rom ? "true" : "false");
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
                          sum, ev, raw[0] ? raw : NULL);
    } else if (ext_storage_tmpfs > 0) {
        hb_add_finding_ex(rep, "C4", "ksu_renameat2_tmpfs", "ksu_vfs",
                          "跨挂载点重命名边界与临时骨架目录异常",
                          2, 25, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_SUSPICIOUS,
                          "External Android/{data,obb} tmpfs isolation detected",
                          ev, raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "All %d RO parent->child pairs returned -EROFS; 0 tmpfs skeletons", pairs_tested);
        hb_add_finding_ex(rep, "C4", "ksu_renameat2_tmpfs", "ksu_vfs",
                          "跨挂载点重命名边界与临时骨架目录异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "renameat2(276) verified single vfsmount per RO partition",
                          raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [B6] getpriority / setpriority(-20) Profile-Aware Consistency &
 *      SECCOMP_RET_USER_NOTIF Voluntary Context-Switch Lockstep Oracle
 * (Fixes v1.0 nice=+10 self-downgrade bug & Dual-App/Knox/Private Space FP!)
 * ============================================================================ */
static int hb_b6_read_thread_vol_ctx(long *out_vol) {
    char buf[4096];
    long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD,
                              (long)(uintptr_t)"/proc/thread-self/status",
                              O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return -1;
    long n = hb_raw_syscall6(__NR_read, fd, (long)(uintptr_t)buf, sizeof(buf) - 1, 0, 0, 0);
    hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
    if (n <= 0) return -1;
    buf[n] = '\0';
    const char *p = strstr(buf, "voluntary_ctxt_switches:");
    if (!p) return -1;
    p += sizeof("voluntary_ctxt_switches:") - 1;
    while (*p == ' ' || *p == '\t') p++;
    char *endp = NULL;
    long v = strtol(p, &endp, 10);
    if (endp == p) return -1;
    *out_vol = v;
    return 0;
}

static long hb_b6_pick_absent_uid(long start_u, long min_u) {
    for (long u = start_u; u >= min_u; u--) {
        if (u == 9999L) continue;
        if (hb_raw_syscall6(__NR_getpriority, PRIO_USER, u, 0, 0, 0, 0) == -ESRCH) {
            return u;
        }
    }
    return -1L;
}

void hb_probe_b6_priority_inline(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;

    long my_uid = (long)getuid();
    long my_user_id = my_uid / 100000L;
    long my_appid = my_uid % 100000L;
    long app_base = my_user_id * 100000L + 10000L;

    const long mandatory[] = { 0, 1000, my_uid };
    int mand_hidden = 0, gp_sp_mis = 0;
    char pev[350] = "";

    /* IMPORTANT: pass niceval = -20 (NEVER +10!) so setpriority fails with -EACCES
     * after find_user() without permanently lowering our own thread priority! */
    for (size_t i = 0; i < sizeof(mandatory) / sizeof(mandatory[0]); i++) {
        long u = mandatory[i];
        long gp = hb_raw_syscall6(__NR_getpriority, PRIO_USER, u, 0, 0, 0, 0);
        long sp = hb_raw_syscall6(__NR_setpriority, PRIO_USER, u, -20L, 0, 0, 0);
        if (gp == -ESRCH) {
            mand_hidden++;
            snprintf(pev, sizeof(pev), "mandatory uid=%ld hidden (getprio=-ESRCH setprio=%ld)", u, sp);
        } else if ((gp >= 1 && sp == -ESRCH) || (gp == -ESRCH && sp != -ESRCH)) {
            gp_sp_mis++;
            snprintf(pev, sizeof(pev), "uid=%ld getprio=%ld != setprio(-20)=%ld", u, gp, sp);
        }
    }

    /* Zero-noise SECCOMP_RET_USER_NOTIF lockstep oracle:
     * Native sys_getpriority/setpriority never sleeps (only rcu_read_lock/tasklist read lock),
     * so 32 tight calls add 0 voluntary_ctxt_switches; SECCOMP_RET_USER_NOTIF blocks in
     * wait_for_completion_interruptible() on every trapped call -> exact +32 per round! */
    enum { NOTIF_N = 32 };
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
            for (int k = 0; k < NOTIF_N; k++) (void)hb_raw_syscall6(__NR_getpid, 0, 0, 0, 0, 0, 0);
            if (hb_b6_read_thread_vol_ctx(&v1) != 0) { notif_avail = 0; break; }
            notif_ctrl[r] = v1 - v0;

            if (hb_b6_read_thread_vol_ctx(&v0) != 0) { notif_avail = 0; break; }
            for (int k = 0; k < NOTIF_N; k++) (void)hb_raw_syscall6(__NR_getpriority, PRIO_USER, u_lo, 0, 0, 0, 0);
            if (hb_b6_read_thread_vol_ctx(&v1) != 0) { notif_avail = 0; break; }
            notif_gplo[r] = v1 - v0;

            if (hb_b6_read_thread_vol_ctx(&v0) != 0) { notif_avail = 0; break; }
            for (int k = 0; k < NOTIF_N; k++) (void)hb_raw_syscall6(__NR_getpriority, PRIO_USER, u_hi, 0, 0, 0, 0);
            if (hb_b6_read_thread_vol_ctx(&v1) != 0) { notif_avail = 0; break; }
            notif_gphi[r] = v1 - v0;

            if (hb_b6_read_thread_vol_ctx(&v0) != 0) { notif_avail = 0; break; }
            for (int k = 0; k < NOTIF_N; k++) (void)hb_raw_syscall6(__NR_setpriority, PRIO_USER, u_hi, -20L, 0, 0, 0);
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
        if (hb_raw_syscall6(__NR_getpriority, PRIO_USER, u, 0, 0, 0, 0) != -ESRCH) sys_vis++;
    }
    for (long u = app_base; u <= app_base + 999L; u++) {
        long gp = hb_raw_syscall6(__NR_getpriority, PRIO_USER, u, 0, 0, 0, 0);
        long sp = hb_raw_syscall6(__NR_setpriority, PRIO_USER, u, -20L, 0, 0, 0);
        if (gp != -ESRCH) app_vis++;
        if ((gp == -ESRCH) != (sp == -ESRCH)) {
            /* Retry once immediately to eliminate transient lmkd process exit race between the two syscalls */
            long gp2 = hb_raw_syscall6(__NR_getpriority, PRIO_USER, u, 0, 0, 0, 0);
            long sp2 = hb_raw_syscall6(__NR_setpriority, PRIO_USER, u, -20L, 0, 0, 0);
            if ((gp2 == -ESRCH) != (sp2 == -ESRCH)) {
                gp_sp_mis++;
                if (pev[0] == '\0') snprintf(pev, sizeof(pev), "app uid=%ld getprio=%ld vs setprio(-20)=%ld", u, gp2, sp2);
            }
        }
    }

    rep->prio_sys_visible = sys_vis;
    rep->prio_app_visible = app_vis;

    /* Only enforce sibling-app-wipe T1 on primary user (userId==0) to avoid Dual-App/Knox/PrivateSpace FP */
    int app_uids_wiped = (my_user_id == 0 && my_appid >= 10000L && my_appid < 20000L &&
                          sys_vis >= 10 && app_vis <= 1);

    char raw[640] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"myUid\":%ld,\"userId\":%ld,\"scanBase\":%ld,\"sysVisible\":%d,"
                 "\"appVisible\":%d,\"mandHidden\":%d,\"gpSpMismatch\":%d,"
                 "\"notifCtxAvail\":%s,\"notifCtxHit\":%s,"
                 "\"notifCtrl\":[%ld,%ld],\"notifGpLo\":[%ld,%ld],"
                 "\"notifGpHi\":[%ld,%ld],\"notifSpHi\":[%ld,%ld]}",
                 my_uid, my_user_id, app_base, sys_vis, app_vis, mand_hidden, gp_sp_mis,
                 notif_avail ? "true" : "false", notif_hit ? "true" : "false",
                 notif_ctrl[0], notif_ctrl[1], notif_gplo[0], notif_gplo[1],
                 notif_gphi[0], notif_gphi[1], notif_sphi[0], notif_sphi[1]);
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
                          sum, pev, raw[0] ? raw : NULL);
    } else if (app_uids_wiped) {
        snprintf(pev, sizeof(pev),
                 "getpriority(PRIO_USER) sees %d system UIDs [1000..2000] yet ONLY %d app UID (self=%ld) in [%ld..%ld]",
                 sys_vis, app_vis, my_uid, app_base, app_base + 999L);
        hb_add_finding_ex(rep, "B6", "ksu_priority_inline", "ksu_abi",
                          "用户进程优先级系统调用双向一致性",
                          1, 60, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          "TIF_SECCOMP-gated find_user() inline hook stripped all sibling app UIDs",
                          pev, raw[0] ? raw : NULL);
    } else {
        snprintf(pev, sizeof(pev),
                 "userId=%ld sys_visible=%d app_visible=%d mismatch=0 notif_vol_ctx(ctrl=%ld/%ld gp_hi=%ld/%ld)",
                 my_user_id, sys_vis, app_vis, notif_ctrl[0], notif_ctrl[1], notif_gphi[0], notif_gphi[1]);
        hb_add_finding_ex(rep, "B6", "ksu_priority_inline", "ksu_abi",
                          "用户进程优先级系统调用双向一致性",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN,
                          "Priority syscalls consistent across system & app UIDs",
                          pev, raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [D2S] Active SELinux Enforcement & status read() vs mmap(g_pg) Split-Brain
 * ============================================================================ */
struct hb_se_status_t {
    uint32_t version;
    uint32_t sequence;
    uint32_t enforcing;
    uint32_t policyload;
    uint32_t deny_unknown;
};

void hb_probe_d2s_selinux_active(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;
    size_t pg = ctx->snap.page_size ? ctx->snap.page_size : 4096;

    /* J1: Fix DAC-masking-MAC flaw!
     * /sys/fs/selinux/{enforce (0644), status (0444), policyvers (0444)} are DAC world-readable;
     * on Enforcing untrusted_app, AOSP CTS neverallow guarantees open(O_RDONLY) MUST return -EACCES.
     * In Permissive jailbreak mode, open(O_RDONLY) succeeds (fd >= 0) even if selinux_hide spoofs content! */
    int is_untrusted = (rep->uid >= 10000 && strstr(rep->selinux_ctx, "untrusted_app") != NULL);

    long fe_rd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)"/sys/fs/selinux/enforce",
                                 O_RDONLY | O_CLOEXEC, 0, 0, 0);
    int enf_rd_err = (fe_rd >= 0) ? 0 : (int)(-fe_rd);
    int enf_byte = -1;
    if (fe_rd >= 0) {
        char c = 0;
        if (hb_raw_syscall6(__NR_read, fe_rd, (long)(uintptr_t)&c, 1, 0, 0, 0) == 1) enf_byte = (unsigned char)c;
        hb_raw_syscall6(__NR_close, fe_rd, 0, 0, 0, 0, 0);
    }

    long fpv = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)"/sys/fs/selinux/policyvers",
                               O_RDONLY | O_CLOEXEC, 0, 0, 0);
    int pv_rd_err = (fpv >= 0) ? 0 : (int)(-fpv);
    if (fpv >= 0) hb_raw_syscall6(__NR_close, fpv, 0, 0, 0, 0, 0);

    long fmod = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)"/proc/modules",
                                O_RDONLY | O_CLOEXEC, 0, 0, 0);
    int mod_rd_err = (fmod >= 0) ? 0 : (int)(-fmod);
    if (fmod >= 0) hb_raw_syscall6(__NR_close, fmod, 0, 0, 0, 0, 0);

    long sfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)"/sys/fs/selinux/status",
                               O_RDONLY | O_CLOEXEC, 0, 0, 0);
    int se_err = (sfd >= 0) ? 0 : (int)(-sfd);
    int rd_ok = 0, mm_ok = 0, mm_err = 0;
    struct hb_se_status_t rs, ms;
    memset(&rs, 0, sizeof(rs));
    memset(&ms, 0, sizeof(ms));

    if (sfd >= 0) {
        if (read((int)sfd, &rs, sizeof(rs)) == (ssize_t)sizeof(rs)) rd_ok = 1;
        void *p = mmap(NULL, pg, PROT_READ, MAP_SHARED, (int)sfd, 0);
        if (p != MAP_FAILED) {
            memcpy(&ms, p, sizeof(ms));
            mm_ok = 1;
            munmap(p, pg);
        } else {
            mm_err = errno;
        }
        hb_raw_syscall6(__NR_close, sfd, 0, 0, 0, 0, 0);
    }

    int mac_bypass_cnt = 0;
    if (is_untrusted) {
        if (enf_rd_err == 0) mac_bypass_cnt++;
        if (se_err == 0) mac_bypass_cnt++;
        if (pv_rd_err == 0) mac_bypass_cnt++;
    }
    int permissive_val = (enf_byte == '0') || (rd_ok && rs.enforcing == 0) || (mm_ok && ms.enforcing == 0);
    rep->selinux_enforcing_verified = (mac_bypass_cnt == 0 && !permissive_val);

    char sev[340];
    snprintf(sev, sizeof(sev),
             "ro_open(enf=%d[b=%d],status=%d,pv=%d,mods=%d) macBypass=%d rd=%d(seq=%u enf=%u pl=%u) mm=%d(seq=%u enf=%u pl=%u) ctx=%s",
             enf_rd_err, enf_byte, se_err, pv_rd_err, mod_rd_err, mac_bypass_cnt,
             rd_ok, rs.sequence, rs.enforcing, rs.policyload,
             mm_ok, ms.sequence, ms.enforcing, ms.policyload,
             rep->selinux_ctx[0] ? rep->selinux_ctx : "?");

    char raw[420] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"isUntrusted\":%s,\"enforceRdErr\":%d,\"enforceByte\":%d,\"statusOpenErr\":%d,"
                 "\"policyversRdErr\":%d,\"procModulesRdErr\":%d,\"macBypassCount\":%d,"
                 "\"pageSize\":%zu,\"rdOk\":%d,\"rdSeq\":%u,\"rdEnf\":%u,\"rdPl\":%u,"
                 "\"mmOk\":%d,\"mmErr\":%d,\"mmSeq\":%u,\"mmEnf\":%u,\"mmPl\":%u}",
                 is_untrusted ? "true" : "false", enf_rd_err, enf_byte, se_err, pv_rd_err, mod_rd_err,
                 mac_bypass_cnt, pg, rd_ok, rs.sequence, rs.enforcing, rs.policyload,
                 mm_ok, mm_err, ms.sequence, ms.enforcing, ms.policyload);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (mac_bypass_cnt > 0 || permissive_val) {
        hb_add_finding_ex(rep, "D2S", "ksu_selinux", "ksu_abi",
                          "安全强制模式与策略接口访问异常",
                          1, 70, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          "SELinux Permissive / MAC bypass detected (untrusted_app opened selinuxfs!)",
                          sev, raw[0] ? raw : NULL);
    } else if (rd_ok && mm_ok &&
               (rs.sequence != ms.sequence || rs.policyload != ms.policyload || rs.enforcing != ms.enforcing)) {
        hb_add_finding_ex(rep, "D2S", "ksu_selinux", "ksu_abi",
                          "安全强制模式与策略接口访问异常",
                          1, 60, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          "selinux_hide split-brain: status read() != mmap()",
                          sev, raw[0] ? raw : NULL);
    } else if ((rd_ok && rs.policyload > 2) || (mm_ok && ms.policyload > 2)) {
        hb_add_finding_ex(rep, "D2S", "ksu_selinux", "ksu_abi",
                          "安全强制模式与策略接口访问异常",
                          2, 30, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_SUSPICIOUS,
                          "Runtime SELinux policy reloads > 2 detected",
                          sev, raw[0] ? raw : NULL);
    } else {
        hb_add_finding_ex(rep, "D2S", "ksu_selinux", "ksu_abi",
                          "安全强制模式与策略接口访问异常",
                          1, 0, 3, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN,
                          "SELinux Enforcing MAC verified (all world-readable selinuxfs nodes denied EACCES)",
                          sev, raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [D3] /dev/__properties__/property_info vs Disk *_property_contexts + ro.* serial
 * ============================================================================ */
typedef struct {
    char items[1024][80];
    int count;
} ctx_set_t;

static void ctx_set_add(ctx_set_t *s, const char *val) {
    if (!val || strncmp(val, "u:object_r:", 11) != 0) return;
    if (s->count >= 1024) return;
    for (int i = 0; i < s->count; i++) {
        if (strcmp(s->items[i], val) == 0) return;
    }
    snprintf(s->items[s->count++], sizeof(s->items[0]), "%s", val);
}

static int ctx_set_has(const ctx_set_t *s, const char *val) {
    for (int i = 0; i < s->count; i++) {
        if (strcmp(s->items[i], val) == 0) return 1;
    }
    return 0;
}

/* Parse AOSP PropertyInfoArea binary header (v1, Android 10-17) */
static int parse_property_info_contexts(ctx_set_t *out, uint32_t *out_ver) {
    char *buf = NULL;
    size_t len = 0;
    if (hb_raw_read_file("/dev/__properties__/property_info", &buf, &len, NULL) != 0 || !buf) {
        return -1;
    }
    if (len < 28) { free(buf); return -1; }

    uint32_t cur_ver, min_ver, area_sz, ctx_off, typ_off;
    memcpy(&cur_ver, buf + 0, 4);
    memcpy(&min_ver, buf + 4, 4);
    memcpy(&area_sz, buf + 8, 4);
    memcpy(&ctx_off, buf + 12, 4);
    memcpy(&typ_off, buf + 16, 4);
    if (out_ver) *out_ver = cur_ver;

    /* Forward-compat guard (Android 18 v2 safe fallback) */
    if (min_ver > 1 || area_sz > len || ctx_off < 24 || ctx_off >= area_sz ||
        typ_off <= ctx_off || typ_off > area_sz) {
        free(buf);
        return -2;
    }

    /* SerializedContextArray layout: uint32_t num_contexts; uint32_t offsets[num_contexts]; */
    const uint8_t *base = (const uint8_t *)buf;
    if (ctx_off + 4 <= area_sz) {
        uint32_t num = 0;
        memcpy(&num, base + ctx_off, 4);
        if (num > 0 && num < 4096 && ctx_off + 4 + (size_t)num * 4 <= area_sz) {
            for (uint32_t i = 0; i < num; i++) {
                uint32_t soff = 0;
                memcpy(&soff, base + ctx_off + 4 + i * 4, 4);
                if (soff < area_sz) {
                    const char *s = (const char *)(base + soff);
                    size_t maxl = area_sz - soff;
                    if (strnlen(s, maxl) < maxl && strncmp(s, "u:object_r:", 11) == 0) {
                        ctx_set_add(out, s);
                    }
                }
            }
        }
    }
    free(buf);
    return 0;
}

static int parse_disk_property_contexts(ctx_set_t *out, int *files_read) {
    static const char *const k_paths[] = {
        "/system/etc/selinux/plat_property_contexts",
        "/system_ext/etc/selinux/system_ext_property_contexts",
        "/product/etc/selinux/product_property_contexts",
        "/vendor/etc/selinux/vendor_property_contexts",
        "/odm/etc/selinux/odm_property_contexts",
        "/odm/etc/selinux/precompiled_property_contexts"
    };
    int plat_ok = 0, vend_ok = 0;
    *files_read = 0;

    for (size_t i = 0; i < sizeof(k_paths) / sizeof(k_paths[0]); i++) {
        char *buf = NULL;
        if (hb_raw_read_file(k_paths[i], &buf, NULL, NULL) != 0 || !buf) continue;
        (*files_read)++;
        if (i == 0) plat_ok = 1;
        if (i == 3 || i == 5) vend_ok = 1;

        char *line = buf;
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
            line = nl ? (nl + 1) : NULL;
        }
        free(buf);
    }
    return (plat_ok && vend_ok) ? 0 : -1;
}

typedef struct {
    int ro_total;
    int ro_sec_modified;
    int ro_other_modified;
    char first_mod[220];
} ro_serial_ctx_t;

/* Bootloader / kernel-cmdline immutable security properties:
 * Stock init writes these ONCE from bootconfig/cmdline; unlike OEM multi-partition
 * build.prop properties (e.g. ro.oplus.image.customize.name), these NEVER get
 * overridden by layered partition build.prop files on stock Android! */
static int is_security_immutable_ro_prop(const char *name) {
    static const char *const k_sec[] = {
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

/* J3 / D3+: Bionic prop_area bump-allocator conservation, empty-leaf & leaf-offset monotonicity audit */
typedef struct {
    const uint8_t *data;
    uint32_t data_size;
    uint32_t bytes_used;
    int nodes_visited;
    int empty_leaves;
    int order_anom;
    uint64_t accounted_bytes;
    char order_ev[220];
} pa_walk_t;

static void walk_prop_bt(pa_walk_t *w, uint32_t off, int depth) {
    if (depth > 48 || w->nodes_visited > 2048) return;
    if (off + 20u > w->bytes_used || off + 20u > w->data_size) return;
    w->nodes_visited++;

    uint32_t namelen = 0, prop_off = 0, left = 0, right = 0, children = 0;
    memcpy(&namelen,  w->data + off + 0,  4);
    memcpy(&prop_off, w->data + off + 4,  4);
    memcpy(&left,     w->data + off + 8,  4);
    memcpy(&right,    w->data + off + 12, 4);
    memcpy(&children, w->data + off + 16, 4);
    if (namelen > 256u || off + 20u + namelen + 1u > w->data_size) return;

    uint32_t bt_aligned = ((20u + namelen + 1u + 3u) & ~3u);
    w->accounted_bytes += bt_aligned;

    /* Non-root prop_bt with children==0 && prop==0 cannot exist in stock init (resetprop --delete tombstone!) */
    if (off != 0 && children == 0 && prop_off == 0) {
        w->empty_leaves++;
    }

    if (prop_off != 0 && prop_off + 96u <= w->bytes_used && prop_off + 96u <= w->data_size) {
        uint32_t ser = 0;
        memcpy(&ser, w->data + prop_off, 4);
        const char *pname = (const char *)(w->data + prop_off + 96u);
        size_t maxn = (size_t)(w->data_size - (prop_off + 96u));
        size_t nlen = strnlen(pname, maxn);
        if (nlen < maxn) {
            w->accounted_bytes += ((96u + (uint32_t)nlen + 1u + 3u) & ~3u);
            /* D3+ bump-allocator monotonicity: for leaf security ro.boot.* props (children==0),
             * stock init allocates prop_bt & prop_info back-to-back (prop_off == off + bt_aligned).
             * resetprop --delete + recreate leaves bt in place and appends new prop_info at area tail! */
            if (children == 0 && is_security_immutable_ro_prop(pname)) {
                if (prop_off < off + bt_aligned || prop_off > off + bt_aligned + 256u) {
                    w->order_anom++;
                    if (w->order_ev[0] == '\0') {
                        snprintf(w->order_ev, sizeof(w->order_ev),
                                 "bump-alloc jump on %s (bt=%u exp=%u actual=%u)",
                                 pname, off, off + bt_aligned, prop_off);
                    }
                }
            }
        }
        if (ser & (1u << 16)) { /* kLongFlag */
            uint32_t loff = 0;
            memcpy(&loff, w->data + prop_off + 4u + 56u, 4);
            if (loff > 0 && prop_off + loff < w->data_size) {
                const char *lval = (const char *)(w->data + prop_off + loff);
                size_t maxl = (size_t)(w->data_size - (prop_off + loff));
                size_t llen = strnlen(lval, maxl);
                if (llen < maxl) {
                    w->accounted_bytes += (((uint32_t)llen + 1u + 3u) & ~3u);
                }
            }
        }
    }

    if (left != 0 && left != off) walk_prop_bt(w, left, depth + 1);
    if (right != 0 && right != off) walk_prop_bt(w, right, depth + 1);
    if (children != 0 && children != off) walk_prop_bt(w, children, depth + 1);
}

/* D3+: Re-scan live /proc/self/maps AFTER __system_property_foreach() so 100% of readable
 * /dev/__properties__/u:object_r:* areas are audited via safe copy! */
static void audit_all_prop_areas_live(int *out_areas, int *out_empty_leaves,
                                      int *out_tombstone_areas, int *out_order_anom,
                                      char *ev, size_t ev_sz) {
    *out_areas = 0;
    *out_empty_leaves = 0;
    *out_tombstone_areas = 0;
    *out_order_anom = 0;

    char *mbuf = NULL;
    if (hb_raw_read_file("/proc/self/maps", &mbuf, NULL, NULL) != 0 || !mbuf) return;

    uint8_t *copy_buf = (uint8_t *)malloc(256 * 1024);
    if (!copy_buf) {
        free(mbuf);
        return;
    }

    char *line = mbuf;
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
                size_t sz = (size_t)(e - s);
                if (sz >= 256 && sz <= 256 * 1024) {
                    uint8_t hdr[16];
                    if (hb_safe_copy_from_self((const void *)(uintptr_t)s, hdr, sizeof(hdr)) == 0) {
                        uint32_t bytes_used = 0, magic = 0, ver = 0;
                        memcpy(&bytes_used, hdr + 0, 4);
                        memcpy(&magic,      hdr + 8, 4);
                        memcpy(&ver,        hdr + 12, 4);
                        uint32_t data_sz = (uint32_t)(sz - 128u);
                        if (magic == 0x504f5250U && ver == 0xfc6ed0abU &&
                            bytes_used > 0 && bytes_used <= data_sz &&
                            hb_safe_copy_from_self((const void *)((uintptr_t)s + 128u),
                                                   copy_buf, bytes_used) == 0) {
                            (*out_areas)++;
                            pa_walk_t w;
                            memset(&w, 0, sizeof(w));
                            w.data = copy_buf;
                            w.data_size = bytes_used;
                            w.bytes_used = bytes_used;
                            walk_prop_bt(&w, 0, 0);

                            if (w.empty_leaves > 0 && bytes_used + 4096u < data_sz) {
                                *out_empty_leaves += w.empty_leaves;
                                if (ev[0] == '\0') {
                                    snprintf(ev, ev_sz, "resetprop --delete empty leaf in %s (empty=%d used=%u acct=%llu)",
                                             mp + 20, w.empty_leaves, bytes_used, (unsigned long long)w.accounted_bytes);
                                }
                            }
                            if (w.order_anom > 0) {
                                *out_order_anom += w.order_anom;
                                if (ev[0] == '\0') {
                                    snprintf(ev, ev_sz, "%s (%s)", w.order_ev, mp + 20);
                                }
                            }
                            if (bytes_used + 4096u < data_sz && bytes_used > w.accounted_bytes + 96u) {
                                (*out_tombstone_areas)++;
                            }
                        }
                    }
                }
            }
        }
        line = nl ? (nl + 1) : NULL;
    }

    free(copy_buf);
    free(mbuf);
}

static void ro_serial_read_cb(void *cookie, const char *name, const char *value, uint32_t ser) {
    ro_serial_ctx_t *rc = (ro_serial_ctx_t *)cookie;
    if (!name || strncmp(name, "ro.", 3) != 0) return;
    rc->ro_total++;
    /* AOSP Bionic prop_info::serial layout:
     *   bit 0       = kDirtyBit
     *   bit 16      = kLongFlag (>92B long properties)
     *   bits 24..31 = value length
     *   bits 1..15  = monotonic update counter */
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

void hb_probe_d3_prop_integrity(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;

    ctx_set_t *mem_ctx = (ctx_set_t *)calloc(1, sizeof(ctx_set_t));
    ctx_set_t *disk_ctx = (ctx_set_t *)calloc(1, sizeof(ctx_set_t));
    int diff_hits = 0, disk_files = 0, diff_valid = 0;
    uint32_t pi_ver = 0;
    char ev[350] = "";

    if (mem_ctx && disk_ctx) {
        int mrc = parse_property_info_contexts(mem_ctx, &pi_ver);
        int drc = parse_disk_property_contexts(disk_ctx, &disk_files);
        if (mrc == 0 && drc == 0 && mem_ctx->count > 0 && disk_ctx->count > 0) {
            diff_valid = 1;
            for (int i = 0; i < mem_ctx->count; i++) {
                if (!ctx_set_has(disk_ctx, mem_ctx->items[i])) {
                    diff_hits++;
                    if (ev[0] == '\0') {
                        snprintf(ev, sizeof(ev), "injected property context not on RO disk: %s",
                                 mem_ctx->items[i]);
                    }
                }
            }
        }
    }

    ro_serial_ctx_t rsc;
    memset(&rsc, 0, sizeof(rsc));
    __system_property_foreach(ro_serial_cb, &rsc);

    /* adb_root & ro.boot.selinux=permissive contradiction on production user build */
    char ro_dbg[PROP_VALUE_MAX] = "", ro_sec[PROP_VALUE_MAX] = "";
    char adb_root[PROP_VALUE_MAX] = "", adb_sec[PROP_VALUE_MAX] = "";
    char ro_btype[PROP_VALUE_MAX] = "", ro_bsel[PROP_VALUE_MAX] = "";
    __system_property_get("ro.debuggable", ro_dbg);
    __system_property_get("ro.secure", ro_sec);
    __system_property_get("service.adb.root", adb_root);
    __system_property_get("ro.adb.secure", adb_sec);
    __system_property_get("ro.build.type", ro_btype);
    __system_property_get("ro.boot.selinux", ro_bsel);
    int adb_root_hit = (strcmp(ro_dbg, "0") == 0 && strcmp(ro_sec, "1") == 0 &&
                        (strcmp(adb_root, "1") == 0 || strcmp(adb_sec, "0") == 0));
    int boot_selinux_perm = (strcmp(ro_btype, "user") == 0 && strcasecmp(ro_bsel, "permissive") == 0);

    int pa_areas = 0, pa_empty_leaves = 0, pa_tombstone_areas = 0, pa_order_anom = 0;
    audit_all_prop_areas_live(&pa_areas, &pa_empty_leaves, &pa_tombstone_areas, &pa_order_anom, ev, sizeof(ev));

    if (boot_selinux_perm && ev[0] == '\0') {
        snprintf(ev, sizeof(ev), "ro.build.type=user yet ro.boot.selinux='%s' (Fastboot/Magica jailbreak!)", ro_bsel);
    }
    if (adb_root_hit && ev[0] == '\0') {
        snprintf(ev, sizeof(ev), "ro.debuggable=0 & ro.secure=1 yet service.adb.root='%s' ro.adb.secure='%s'",
                 adb_root, adb_sec);
    }
    if (rsc.ro_sec_modified > 0 && ev[0] == '\0') {
        snprintf(ev, sizeof(ev), "resetprop security ro.* serial>0: %s", rsc.first_mod);
    }

    rep->prop_diff_hits = diff_hits + rsc.ro_sec_modified + adb_root_hit + boot_selinux_perm + pa_empty_leaves;

    char esc_bsel[192];
    hb_json_escape_str(ro_bsel, esc_bsel, sizeof(esc_bsel));

    char raw[700] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"propInfoVer\":%u,\"memContexts\":%d,\"diskContexts\":%d,\"diskFiles\":%d,"
                 "\"diffValid\":%s,\"diffHits\":%d,\"roTotal\":%d,\"roSecSerialMod\":%d,"
                 "\"roOtherSerialMod\":%d,\"adbRootHit\":%d,\"roBootSelinux\":\"%s\","
                 "\"bootSelinuxPerm\":%d,\"propAreasChecked\":%d,\"paEmptyLeaves\":%d,"
                 "\"paTombstoneAreas\":%d,\"paOrderAnom\":%d}",
                 pi_ver, mem_ctx ? mem_ctx->count : 0, disk_ctx ? disk_ctx->count : 0,
                 disk_files, diff_valid ? "true" : "false", diff_hits,
                 rsc.ro_total, rsc.ro_sec_modified, rsc.ro_other_modified, adb_root_hit,
                 esc_bsel, boot_selinux_perm, pa_areas, pa_empty_leaves,
                 pa_tombstone_areas, pa_order_anom);
    }

    free(mem_ctx);
    free(disk_ctx);

    uint64_t dur = hb_monotonic_us() - t0;
    if (diff_hits > 0 || rsc.ro_sec_modified > 0 || adb_root_hit > 0 || boot_selinux_perm > 0 || pa_empty_leaves > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Property integrity break: ctx_diff=%d ro_sec_mod=%d adb_root=%d boot_sel=%d del_leaf=%d (%d ro.*)",
                 diff_hits, rsc.ro_sec_modified, adb_root_hit, boot_selinux_perm, pa_empty_leaves, rsc.ro_total);
        hb_add_finding_ex(rep, "D3", "ksu_prop_integrity", "ksu_abi",
                          "系统属性共享内存域与只读属性篡改",
                          1, 60, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw[0] ? raw : NULL);
    } else if (pa_order_anom > 0) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Property bump-allocator order anomaly: order_anom=%d across %d prop_areas",
                 pa_order_anom, pa_areas);
        hb_add_finding_ex(rep, "D3", "ksu_prop_integrity", "ksu_abi",
                          "系统属性共享内存域与只读属性篡改",
                          2, 30, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_SUSPICIOUS,
                          sum, ev, raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Property trie, %d prop_areas & security ro.* serials intact (0 ctx_diff, 0 resetprop)",
                 pa_areas);
        hb_add_finding_ex(rep, "D3", "ksu_prop_integrity", "ksu_abi",
                          "系统属性共享内存域与只读属性篡改",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN, sum,
                          "property_info matches disk *_property_contexts & all security ro.* serial_upd==0",
                          raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [D4] Kernel Anchor: auxv AT_ENTRY + [vdso] .note.Linux + /proc/version + MIDR_EL1
 * ============================================================================ */
static int read_vdso_linux_version(uintptr_t vdso_base, size_t vdso_len, uint32_t *out_ver) {
    if (vdso_base == 0 || vdso_len < sizeof(Elf64_Ehdr)) return -1;
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)vdso_base;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_phnum > 32) return -1;
    if (eh->e_phoff > vdso_len ||
        (uint64_t)eh->e_phnum * sizeof(Elf64_Phdr) > vdso_len - eh->e_phoff) return -1;
    const Elf64_Phdr *phdrs = (const Elf64_Phdr *)(vdso_base + eh->e_phoff);
    for (int i = 0; i < eh->e_phnum; i++) {
        if (phdrs[i].p_type != PT_NOTE || phdrs[i].p_memsz < 16 || phdrs[i].p_memsz > 4096) continue;
        if (phdrs[i].p_vaddr > vdso_len || phdrs[i].p_memsz > vdso_len - phdrs[i].p_vaddr) continue;
        const uint8_t *nbuf = (const uint8_t *)(vdso_base + phdrs[i].p_vaddr);
        size_t pos = 0, len = (size_t)phdrs[i].p_memsz;
        while (pos + 12 <= len) {
            uint32_t namesz, descsz, type;
            memcpy(&namesz, nbuf + pos, 4);
            memcpy(&descsz, nbuf + pos + 4, 4);
            memcpy(&type, nbuf + pos + 8, 4);
            size_t noff = pos + 12;
            size_t doff = noff + ((namesz + 3u) & ~3u);
            size_t next = doff + ((descsz + 3u) & ~3u);
            if (next > len || next <= pos) break;
            if (type == 0 && namesz == 6 && descsz == 4 && memcmp(nbuf + noff, "Linux", 6) == 0) {
                memcpy(out_ver, nbuf + doff, 4);
                return 0;
            }
            pos = next;
        }
    }
    return -1;
}

typedef struct {
    uintptr_t at_phdr;
    char exe_path[256];
    uintptr_t app_base;
    char app_path[256];
} main_exe_t;

static int find_main_exe_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    main_exe_t *me = (main_exe_t *)data;
    /* Exact ELF/kernel ABI identity: main executable's dlpi_phdr ALWAYS equals getauxval(AT_PHDR)!
     * Avoids Android 15/16 Bionic ordering where /system/bin/linker64 may appear before app_process64. */
    if (me->at_phdr != 0 && (uintptr_t)info->dlpi_phdr == me->at_phdr) {
        me->app_base = (uintptr_t)info->dlpi_addr;
        if (info->dlpi_name && info->dlpi_name[0] == '/') {
            snprintf(me->app_path, sizeof(me->app_path), "%s", info->dlpi_name);
        } else if (me->exe_path[0] == '/') {
            snprintf(me->app_path, sizeof(me->app_path), "%s", me->exe_path);
        }
        return 1;
    }
    if (me->app_base == 0 && me->exe_path[0] == '/' &&
        info->dlpi_name && strcmp(info->dlpi_name, me->exe_path) == 0) {
        me->app_base = (uintptr_t)info->dlpi_addr;
        snprintf(me->app_path, sizeof(me->app_path), "%s", info->dlpi_name);
    }
    return 0;
}

void hb_probe_d4_kernel_anchor(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;

    int auxv_mismatch = 0, vdso_mismatch = 0, uname_pv_mismatch = 0, dirty_sig = 0;
    int cpu_spoof_mismatch = 0;
    char ev[350] = "";

    /* 1. auxv AT_ENTRY 3-source invariant (YukiZygisk kernel execve AT_ENTRY hijack) */
    uintptr_t ga_entry = (uintptr_t)getauxval(AT_ENTRY);
    uintptr_t file_entry = snap->auxv.at_entry;
    uintptr_t expected_entry = 0;

    main_exe_t me;
    memset(&me, 0, sizeof(me));
    me.at_phdr = snap->auxv.at_phdr ? snap->auxv.at_phdr : (uintptr_t)getauxval(AT_PHDR);
    long rl_exe = hb_raw_syscall6(__NR_readlinkat, AT_FDCWD, (long)(uintptr_t)"/proc/self/exe",
                                  (long)(uintptr_t)me.exe_path, sizeof(me.exe_path) - 1, 0, 0);
    if (rl_exe > 0) me.exe_path[rl_exe] = '\0';
    dl_iterate_phdr(find_main_exe_cb, &me);
    if (me.app_path[0] == '\0' && me.exe_path[0] == '/') {
        snprintf(me.app_path, sizeof(me.app_path), "%s", me.exe_path);
    }
    if (me.app_base != 0 && me.app_path[0] == '/') {
        long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)me.app_path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
        if (fd >= 0) {
            Elf64_Ehdr eh;
            if (hb_raw_syscall6(__NR_pread64, fd, (long)(uintptr_t)&eh, sizeof(eh), 0, 0, 0) == (long)sizeof(eh) &&
                memcmp(eh.e_ident, ELFMAG, SELFMAG) == 0) {
                expected_entry = me.app_base + (uintptr_t)eh.e_entry;
            }
            hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
        }
    }

    if (snap->auxv.auxv_file_ok && ga_entry != 0 && file_entry != 0 && ga_entry != file_entry) {
        auxv_mismatch++;
        snprintf(ev, sizeof(ev), "AT_ENTRY split: getauxval=0x%lx != /proc/self/auxv=0x%lx",
                 (unsigned long)ga_entry, (unsigned long)file_entry);
    } else if (expected_entry != 0 && ga_entry != 0 && ga_entry != expected_entry) {
        auxv_mismatch++;
        snprintf(ev, sizeof(ev), "AT_ENTRY hijack: getauxval=0x%lx != base+e_entry=0x%lx (%s)",
                 (unsigned long)ga_entry, (unsigned long)expected_entry, me.app_path);
    }

    /* 2. [vdso] .note.Linux binary LINUX_VERSION_CODE vs uname().release (major.minor.patch!)
     * Catches 3rd-party kernels (e.g. Pandora 5.10.247 spoofing uname to 5.10.236)! */
    uint32_t vdso_ver = 0;
    int vdso_ok = 0;
    int u_maj = 0, u_min = 0, u_pat = -1;
    if (sscanf(rep->uname_release, "%d.%d.%d", &u_maj, &u_min, &u_pat) < 3) u_pat = -1;
    uintptr_t vdso_base = snap->auxv.at_sysinfo_ehdr ? snap->auxv.at_sysinfo_ehdr : (uintptr_t)getauxval(AT_SYSINFO_EHDR);
    const hb_vma_t *vdso_vma = vdso_base ? hb_find_vma(snap, vdso_base, 0) : NULL;
    size_t vdso_len = (vdso_vma && vdso_vma->r && vdso_vma->end > vdso_base)
                          ? (size_t)(vdso_vma->end - vdso_base) : 0;
    if (vdso_base != 0 && vdso_len >= sizeof(Elf64_Ehdr)) {
        if (read_vdso_linux_version(vdso_base, vdso_len, &vdso_ver) == 0) {
            vdso_ok = 1;
            int vmaj = (int)((vdso_ver >> 16) & 0xffU);
            int vmin = (int)((vdso_ver >> 8) & 0xffU);
            int vpat = (int)(vdso_ver & 0xffU);
            int exp_pat = (u_pat > 255) ? 255 : u_pat; /* Linux KERNEL_VERSION clamps sublevel to 255 */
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
    char *pv = NULL;
    if (hb_raw_read_file("/proc/version", &pv, NULL, NULL) == 0 && pv && pv[0]) {
        size_t l = strlen(pv);
        while (l > 0 && (pv[l - 1] == '\n' || pv[l - 1] == '\r')) pv[--l] = '\0';
        if (rep->uname_release[0] && strstr(pv, rep->uname_release) == NULL) {
            uname_pv_mismatch++;
            if (ev[0] == '\0') snprintf(ev, sizeof(ev), "uname='%s' != /proc/version", rep->uname_release);
        }
    }
    if (strstr(rep->uname_release, "ksu") || strstr(rep->uname_release, "suki") ||
        strstr(rep->uname_release, "apatch") || strstr(rep->uname_release, "-dirty")) {
        dirty_sig = 1;
    }
    free(pv);

    /* 4. Disposable fork() child: EL0 MRS MIDR_EL1 vs /proc/cpuinfo CPU part (cpu_spoof check) */
    uint64_t midr_cpu0 = 0;
    size_t pg = snap->page_size ? snap->page_size : 4096;
    uint64_t *mshm = (uint64_t *)mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (mshm != MAP_FAILED) {
        mshm[0] = 0;
        pid_t pid = fork();
        if (pid == 0) {
            cpu_set_t cs;
            CPU_ZERO(&cs);
            CPU_SET(0, &cs);
            /* Only sample MIDR_EL1 when strictly pinned to CPU 0 (avoids big/little core mismatch if CPU 0 offline) */
            if (sched_setaffinity(0, sizeof(cs), &cs) == 0) {
                mshm[0] = hb_read_midr_el1();
            }
            hb_raw_syscall6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
            __builtin_unreachable();
        } else if (pid > 0) {
            int wst = 0;
            while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {}
            midr_cpu0 = mshm[0];
        }
        munmap(mshm, pg);
    }

    unsigned int hw_impl = (unsigned int)((midr_cpu0 >> 24) & 0xffU);
    unsigned int hw_part = (unsigned int)((midr_cpu0 >> 4) & 0xfffU);
    unsigned int ci_impl = 0, ci_part = 0;
    int ci_parsed = 0;
    char *ci = NULL;
    if (midr_cpu0 != 0 && hb_raw_read_file("/proc/cpuinfo", &ci, NULL, NULL) == 0 && ci) {
        char *line = ci;
        int in_cpu0 = 0;
        while (line && *line) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            if (strncmp(line, "processor", 9) == 0) {
                char *col = strchr(line, ':');
                in_cpu0 = (col && atoi(col + 1) == 0);
            } else if (in_cpu0 && strncmp(line, "CPU implementer", 15) == 0) {
                char *col = strchr(line, ':');
                if (col) ci_impl = (unsigned int)strtoul(col + 1, NULL, 0);
            } else if (in_cpu0 && strncmp(line, "CPU part", 8) == 0) {
                char *col = strchr(line, ':');
                if (col) { ci_part = (unsigned int)strtoul(col + 1, NULL, 0); ci_parsed = 1; break; }
            }
            line = nl ? (nl + 1) : NULL;
        }
        free(ci);
    }
    if (ci_parsed && (ci_impl != hw_impl || ci_part != hw_part)) {
        cpu_spoof_mismatch = 1;
        if (ev[0] == '\0') {
            snprintf(ev, sizeof(ev), "cpu_spoof: MRS MIDR_EL1(impl=0x%x part=0x%x) != /proc/cpuinfo(0x%x/0x%x)",
                     hw_impl, hw_part, ci_impl, ci_part);
        }
    }

    char esc_exe[512];
    hb_json_escape_str(me.app_path, esc_exe, sizeof(esc_exe));

    char raw[768] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"atEntryGetauxval\":\"0x%lx\",\"atEntryFile\":\"0x%lx\",\"atEntryExpected\":\"0x%lx\","
                 "\"mainExe\":\"%s\",\"vdsoOk\":%s,\"vdsoVer\":\"%u.%u.%u\",\"unameVer\":\"%d.%d.%d\","
                 "\"midrCpu0\":\"0x%llx\",\"cpuinfoParsed\":%s,\"cpuinfoImpl\":\"0x%x\",\"cpuinfoPart\":\"0x%x\"}",
                 (unsigned long)ga_entry, (unsigned long)file_entry, (unsigned long)expected_entry,
                 esc_exe, vdso_ok ? "true" : "false",
                 (vdso_ver >> 16) & 0xffU, (vdso_ver >> 8) & 0xffU, vdso_ver & 0xffU,
                 u_maj, u_min, u_pat,
                 (unsigned long long)midr_cpu0, ci_parsed ? "true" : "false", ci_impl, ci_part);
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
                          sum, ev, raw[0] ? raw : NULL);
    } else if (dirty_sig) {
        hb_add_finding_ex(rep, "D4", "ksu_kernel_anchor", "ksu_abi",
                          "进程入口锚点、内核版本与芯片标识一致",
                          2, 30, 4, HB_ISO_FORK, dur, HB_VERDICT_SUSPICIOUS,
                          "Custom root/dirty keyword in uname release", rep->uname_release,
                          raw[0] ? raw : NULL);
    } else {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "AT_ENTRY, [vdso] (%u.%u.%u) & MIDR_EL1 (0x%x/0x%x) all consistent",
                 (vdso_ver >> 16) & 0xffU, (vdso_ver >> 8) & 0xffU, vdso_ver & 0xffU, hw_impl, hw_part);
        hb_add_finding_ex(rep, "D4", "ksu_kernel_anchor", "ksu_abi",
                          "进程入口锚点、内核版本与芯片标识一致",
                          1, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_CLEAN, sum,
                          rep->uname_release, raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [D1A] Phase 4B Disposable fork() Guard-Page ABI Oracles (incl. execveat 281)
 * ============================================================================ */
void hb_probe_d1a_abi_oracle(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;
    size_t pg = ctx->snap.page_size ? ctx->snap.page_size : 4096;

    char *guard = (char *)mmap(NULL, pg * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *edge = (char *)0x1;
    if (guard != MAP_FAILED) {
        mprotect(guard + pg, pg, PROT_NONE);
        edge = guard + pg - 15;
        memcpy(edge, "/system/bin/suX", 15);
    }

    int anomalies = 0, fork_errs = 0;
    char ev[350] = "";
    long r_fa = 0, r_fs = 0, r_sx = 0, r_pr = 0, r_rb = 0, r_ex = 0;
    int s_fa, s_fs, s_sx, s_pr, s_rb = 0, s_ex;

    s_fa = hb_fork_safe_syscall(pg, __NR_faccessat, -1, (long)(uintptr_t)edge, 0x7fffffffL, 0, 0, 0, &r_fa);
    if (s_fa < 0) fork_errs++;
    else if (s_fa == 0 && r_fa != -EINVAL) { anomalies++; snprintf(ev, sizeof(ev), "faccessat(guard,bad_mode)=%ld", r_fa); }

    s_fs = hb_fork_safe_syscall(pg, __NR_newfstatat, -1, (long)(uintptr_t)edge, 0x1L, 0x7fffffffL, 0, 0, &r_fs);
    if (s_fs < 0) fork_errs++;
    else if (s_fs == 0 && r_fs != -EINVAL) { anomalies++; if (!ev[0]) snprintf(ev, sizeof(ev), "newfstatat(guard,bad_flags)=%ld", r_fs); }

    s_sx = hb_fork_safe_syscall(pg, __NR_statx, -1, (long)(uintptr_t)edge, 0x7fffffffL, 0, 0x1L, 0, &r_sx);
    if (s_sx < 0) fork_errs++;
    else if (s_sx == 0 && r_sx != -EINVAL) { anomalies++; if (!ev[0]) snprintf(ev, sizeof(ev), "statx(guard,bad_flags)=%ld", r_sx); }

    s_pr = hb_fork_safe_syscall(pg, __NR_prctl, 0x5f5f5f51L, 1, 1, 1, 1, 0, &r_pr);
    if (s_pr < 0) fork_errs++;
    else if (s_pr == 0 && r_pr != -EINVAL) { anomalies++; if (!ev[0]) snprintf(ev, sizeof(ev), "prctl(0x5f5f5f51)=%ld", r_pr); }

    if (rep->uid != 0) {
        s_rb = hb_fork_safe_syscall(pg, __NR_reboot, 0x11111111L, 0x22222222L, 0, 0x1L, 0, 0, &r_rb);
        if (s_rb < 0) fork_errs++;
        else if (s_rb == 0 && r_rb != -EPERM) { anomalies++; if (!ev[0]) snprintf(ev, sizeof(ev), "reboot(bad_magic)=%ld", r_rb); }
    }

    /* execveat(281): SYSCALL_DEFINE5 evaluates getname_flags() before do_execveat_common(),
     * so pass a valid non-existent path + invalid flags 0x7fffffff:
     * native do_execveat_common checks flags BEFORE path lookup -> MUST return -EINVAL (-22) unless SIGSYS! */
    static const char k_exec_path[] = "/system/bin/_hb_exec_0";
    s_ex = hb_fork_safe_syscall(pg, __NR_execveat, AT_FDCWD, (long)(uintptr_t)k_exec_path,
                                0, 0, 0x7fffffffL, 0, &r_ex);
    if (s_ex < 0) fork_errs++;
    else if (s_ex == 0 && r_ex != -EINVAL && r_ex != -ENOSYS) {
        anomalies++;
        if (!ev[0]) snprintf(ev, sizeof(ev), "execveat(valid_path,bad_flags)=%ld (exp -22)", r_ex);
    }

    /* /system/bin/su semantic bait parity */
    long r_su = hb_raw_syscall6(__NR_faccessat, AT_FDCWD, (long)(uintptr_t)"/system/bin/su", 0, 0, 0, 0);
    long r_ct = hb_raw_syscall6(__NR_faccessat, AT_FDCWD, (long)(uintptr_t)"/system/bin/_hb_ctrl_99", 0, 0, 0, 0);
    if (r_su == 0 || (r_su != r_ct && r_ct == -ENOENT)) {
        anomalies++;
        if (!ev[0]) snprintf(ev, sizeof(ev), "faccessat(/system/bin/su)=%ld != ctrl=%ld", r_su, r_ct);
    }

    if (guard != MAP_FAILED) munmap(guard, pg * 2);

    rep->abi_oracle_anomalies = anomalies;
    char raw[512] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"faccessat\":[%d,%ld],\"newfstatat\":[%d,%ld],\"statx\":[%d,%ld],"
                 "\"prctl\":[%d,%ld],\"reboot\":[%d,%ld],\"execveat\":[%d,%ld],\"suBait\":[%ld,%ld]}",
                 s_fa, r_fa, s_fs, r_fs, s_sx, r_sx, s_pr, r_pr, s_rb, r_rb, s_ex, r_ex, r_su, r_ct);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (anomalies > 0) {
        char sum[200];
        snprintf(sum, sizeof(sum), "%d Linux syscall ABI precedence / bait violation(s)", anomalies);
        hb_add_finding_ex(rep, "D1A", "ksu_abi_oracle", "ksu_abi",
                          "内核系统调用 ABI 优先级与哨兵页校验",
                          1, 60, 4, HB_ISO_FORK, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw[0] ? raw : NULL);
    } else if (fork_errs >= 5) {
        hb_add_finding_ex(rep, "D1A", "ksu_abi_oracle", "ksu_abi",
                          "内核系统调用 ABI 优先级与哨兵页校验",
                          1, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_UNAVAILABLE,
                          "Disposable fork() unavailable during syscall ABI oracle",
                          "degraded cleanly without false positive", raw[0] ? raw : NULL);
    } else {
        hb_add_finding_ex(rep, "D1A", "ksu_abi_oracle", "ksu_abi",
                          "内核系统调用 ABI 优先级与哨兵页校验",
                          1, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_CLEAN,
                          "All 7 syscall ABI precedence checks (incl. execveat) match clean Linux",
                          "faccessat/newfstatat/statx/prctl/reboot/execveat/su-bait OK",
                          raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [D5] Phase 4C Disposable fork() Child: APatch __NR_truncate(45) Dual-Mode Oracle
 * ============================================================================ */
typedef struct {
    int sigsys;
    int lazy_fault_hits;   /* <6.7 / non-nofault: mincore 0->1 or delta_minflt >= 1 */
    long lazy_minflt_delta;
    int cold_runs_hit;     /* >=6.7: count of runs with R3 >= 1.45 && delta_ns >= 45 */
    double r3_med[3];
    double delta_ns[3];
    int big_cpu;
    char ev[320];
} d5_res_t;

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

void hb_probe_d5_apatch_truncate(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_proc_snap_t *snap = &ctx->snap;
    hb_native_report_t *rep = ctx->rep;
    size_t pg = snap->page_size ? snap->page_size : 4096;

    d5_res_t *shm = (d5_res_t *)mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shm == MAP_FAILED) return;
    memset(shm, 0, sizeof(*shm));

    pid_t pid = fork();
    if (pid == 0) {
        /* 1. Mode D5-A: Untouched lazy anon pages (zero timing, 100% deterministic on <6.7) */
        static const long k_neg_lens[3] = {
            (long)0x8000000011581000LL,
            (long)0xFFFFFFFF11581000LL,
            -1L
        };
        for (int k = 0; k < 3; k++) {
            void *p = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) continue;
            unsigned char mc_before = 0, mc_after = 0;
            volatile struct rusage ru0, ru1;
            memset((void *)&ru0, 0, sizeof(ru0));
            memset((void *)&ru1, 0, sizeof(ru1));
            (void)mincore(p, pg, &mc_before);
            getrusage(RUSAGE_SELF, (struct rusage *)&ru0);
            long tr = hb_raw_syscall6(__NR_truncate, (long)(uintptr_t)p, k_neg_lens[k], 0, 0, 0, 0);
            getrusage(RUSAGE_SELF, (struct rusage *)&ru1);
            (void)mincore(p, pg, &mc_after);
            long dflt = ru1.ru_minflt - ru0.ru_minflt;
            /* Require mincore 0 -> 1 on the exact untouched lazy page p (eliminates unrelated stack CoW faults!) */
            if ((mc_before & 1) == 0 && (mc_after & 1) != 0) {
                shm->lazy_fault_hits++;
                shm->lazy_minflt_delta = dflt;
                if (shm->ev[0] == '\0') {
                    snprintf(shm->ev, sizeof(shm->ev),
                             "truncate(lazy_page, 0x%lx)=%ld faulted page! mincore:%u->%u dminflt=%ld",
                             (unsigned long)k_neg_lens[k], tr, mc_before & 1, mc_after & 1, dflt);
                }
            }
            munmap(p, pg);
        }

        /* 2. Mode D5-B (GKI >= 6.7): 32MB resident cold-page TLB/DRAM amplification */
        int is_ge_67 = (snap->kernel_major > 6 || (snap->kernel_major == 6 && snap->kernel_minor >= 7));
        if (is_ge_67 && shm->lazy_fault_hits == 0) {
            /* Pin to highest available CPU (typically prime/big core on ARM64 SoCs) */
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

            const size_t cold_sz = 32 * 1024 * 1024;
            const size_t n_pages = cold_sz / pg;
            uint8_t *cold = (uint8_t *)mmap(NULL, cold_sz, PROT_READ | PROT_WRITE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            char *hot_empty = (char *)mmap(NULL, pg, PROT_READ | PROT_WRITE,
                                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (cold != MAP_FAILED && hot_empty != MAP_FAILED) {
                /* Touch all cold pages so mincore==1 (nofault cannot fail; must suffer real TLB/DRAM miss) */
                for (size_t i = 0; i < n_pages; i++) {
                    memset(cold + i * pg, 'A', 127);
                    cold[i * pg + 127] = '\0';
                }
                hot_empty[0] = '\0';

                uint64_t freq = hb_read_cntfrq();
                if (freq == 0) freq = 19200000ULL;
                const int N = 1500;
                const size_t tbuf_sz = ((size_t)N * 2 * sizeof(uint64_t) + pg - 1) & ~(pg - 1);
                uint64_t *tbuf = (uint64_t *)mmap(NULL, tbuf_sz, PROT_READ | PROT_WRITE,
                                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (tbuf != MAP_FAILED) {
                    uint64_t *ta = tbuf;
                    uint64_t *tb = tbuf + N;
                    const long magic_x1 = (long)0x8000000011581000LL;
                    for (int run = 0; run < 3; run++) {
                        for (int i = 0; i < N; i++) {
                            uint64_t s0 = hb_read_cntvct();
                            hb_raw_syscall6(__NR_truncate, (long)(uintptr_t)hot_empty, magic_x1, 0, 0, 0, 0);
                            uint64_t s1 = hb_read_cntvct();
                            ta[i] = s1 - s0;

                            /* Stride across 32MB with prime page step to defeat HW prefetcher */
                            size_t pidx = ((size_t)(run * N + i) * 131ULL) % n_pages;
                            void *cp = cold + pidx * pg;
                            uint64_t s2 = hb_read_cntvct();
                            hb_raw_syscall6(__NR_truncate, (long)(uintptr_t)cp, magic_x1, 0, 0, 0, 0);
                            uint64_t s3 = hb_read_cntvct();
                            tb[i] = s3 - s2;
                        }
                        qsort(ta, (size_t)N, sizeof(uint64_t), cmp_u64);
                        qsort(tb, (size_t)N, sizeof(uint64_t), cmp_u64);
                        uint64_t ma = ta[N / 2], mb = tb[N / 2];
                        double ratio = (ma > 0) ? ((double)mb / (double)ma) : 1.0;
                        double dns = ((double)((int64_t)mb - (int64_t)ma) * 1e9) / (double)freq;
                        shm->r3_med[run] = ratio;
                        shm->delta_ns[run] = dns;
                        if (ratio >= 1.45 && dns >= 45.0) shm->cold_runs_hit++;
                    }
                    if (shm->cold_runs_hit == 3 && shm->ev[0] == '\0') {
                        snprintf(shm->ev, sizeof(shm->ev),
                                 "3/3 cold-page TLB/DRAM runs hit on cpu%d: R3=%.2f/%.2f/%.2f d=%.0f/%.0f/%.0fns",
                                 target_cpu, shm->r3_med[0], shm->r3_med[1], shm->r3_med[2],
                                 shm->delta_ns[0], shm->delta_ns[1], shm->delta_ns[2]);
                    }
                    munmap(tbuf, tbuf_sz);
                }
            }
            if (cold != MAP_FAILED) munmap(cold, cold_sz);
            if (hot_empty != MAP_FAILED) munmap(hot_empty, pg);
        }

        hb_raw_syscall6(__NR_exit_group, 0, 0, 0, 0, 0, 0);
        __builtin_unreachable();
    } else if (pid > 0) {
        int wst = 0;
        while (waitpid(pid, &wst, 0) < 0 && errno == EINTR) {}
        if (WIFSIGNALED(wst) && WTERMSIG(wst) == SIGSYS) shm->sigsys = 1;
    }

    char raw[512] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
                 "{\"sigsys\":%d,\"kernel\":\"%d.%d\",\"lazyFaultHits\":%d,\"lazyMinfltDelta\":%ld,"
                 "\"bigCpu\":%d,\"coldRunsHit\":%d,\"r3\":[%.3f,%.3f,%.3f],\"deltaNs\":[%.1f,%.1f,%.1f]}",
                 shm->sigsys, snap->kernel_major, snap->kernel_minor,
                 shm->lazy_fault_hits, shm->lazy_minflt_delta, shm->big_cpu, shm->cold_runs_hit,
                 shm->r3_med[0], shm->r3_med[1], shm->r3_med[2],
                 shm->delta_ns[0], shm->delta_ns[1], shm->delta_ns[2]);
    }

    uint64_t dur = hb_monotonic_us() - t0;
    if (shm->sigsys) {
        hb_add_finding_ex(rep, "D5", "ksu_apatch_truncate", "ksu_abi",
                          "负长度截断系统调用边界行为异常",
                          1, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_UNAVAILABLE,
                          "__NR_truncate blocked by Seccomp (SIGSYS) in isolated child",
                          "gracefully degraded; parent unaffected", raw[0] ? raw : NULL);
    } else if (shm->lazy_fault_hits > 0 || shm->cold_runs_hit == 3) {
        char sum[220];
        snprintf(sum, sizeof(sum),
                 "Negative-length __NR_truncate(45) supercall boundary anomaly (lazy=%d cold_3of3=%d)",
                 shm->lazy_fault_hits, shm->cold_runs_hit);
        hb_add_finding_ex(rep, "D5", "ksu_apatch_truncate", "ksu_abi",
                          "负长度截断系统调用边界行为异常",
                          1, 65, 4, HB_ISO_FORK, dur, HB_VERDICT_DETECTED,
                          sum, shm->ev, raw[0] ? raw : NULL);
    } else {
        char cev[220];
        snprintf(cev, sizeof(cev),
                 "lazy_fault=0; GKI %d.%d 32MB cold-page R3=%.2f/%.2f/%.2f (d=%.0f/%.0f/%.0fns) on cpu%d",
                 snap->kernel_major, snap->kernel_minor,
                 shm->r3_med[0], shm->r3_med[1], shm->r3_med[2],
                 shm->delta_ns[0], shm->delta_ns[1], shm->delta_ns[2], shm->big_cpu);
        hb_add_finding_ex(rep, "D5", "ksu_apatch_truncate", "ksu_abi",
                          "负长度截断系统调用边界行为异常",
                          1, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_CLEAN,
                          "__NR_truncate(45) short-circuits cleanly on length < 0",
                          cev, raw[0] ? raw : NULL);
    }
    munmap(shm, pg);
}

/* ============================================================================
 * [D6] KSU Jailbreak Mode Chronometer & Soft-Reboot Generation Oracle (J6 / J7)
 *
 * Pierces KSU v3.3.1+ selinux_hide (shadow backup policydb + fake_status) AND
 * soft_restart_fix (kernel PID wrap) strictly from non-root untrusted_app:
 *  - J6: /sys/fs/selinux/enforce VFS inode mtime/ctime late-load timestamp cliff
 *        vs boot-time /sys/fs/selinux/{class,booleans,policy} & boot_epoch.
 *  - J7: Bionic prop_area serial counters on init.svc.zygote, init.svc.surfaceflinger,
 *        and sys.boot_completed vs untouched core daemons (statsd/tombstoned/adbd).
 * ============================================================================ */
typedef uint32_t (*fn_d6_prop_serial_t)(const prop_info *);
static pthread_once_t s_d6_serial_once = PTHREAD_ONCE_INIT;
static fn_d6_prop_serial_t s_d6_prop_serial = NULL;
static void d6_resolve_prop_serial_once(void) {
    s_d6_prop_serial = (fn_d6_prop_serial_t)dlsym(RTLD_DEFAULT, "__system_property_serial");
}

static int d6_read_prop_meta(const char *name, char *val_out, size_t val_cap,
                             uint32_t *raw_ser_out, uint32_t *cnt_out) {
    if (val_out && val_cap > 0) val_out[0] = '\0';
    if (raw_ser_out) *raw_ser_out = 0;
    if (cnt_out) *cnt_out = 0;
    pthread_once(&s_d6_serial_once, d6_resolve_prop_serial_once);
    const prop_info *pi = __system_property_find(name);
    if (!pi) return 0;
    uint32_t ser = 0;
    if (s_d6_prop_serial) {
        ser = s_d6_prop_serial(pi);
    } else {
        memcpy(&ser, pi, sizeof(ser)); /* prop_info::serial is at offset 0 on Bionic */
    }
    if (raw_ser_out) *raw_ser_out = ser;
    if (cnt_out) *cnt_out = (ser >> 1) & 0x7fffu;
    if (val_out && val_cap > 0) {
        char tmp[PROP_VALUE_MAX];
        int n = __system_property_get(name, tmp);
        if (n > 0) {
            /* Sanitize for JSON safety */
            size_t j = 0;
            for (int i = 0; i < n && tmp[i] && j + 1 < val_cap; i++) {
                unsigned char c = (unsigned char)tmp[i];
                if (c == '"' || c == '\\') continue;
                if (c >= 0x20 && c < 0x7f) val_out[j++] = (char)c;
            }
            val_out[j] = '\0';
        }
    }
    return 1;
}

static int d6_raw_stat(const char *path, int64_t *out_mtime, int64_t *out_ctime) {
    struct stat st;
    memset(&st, 0, sizeof(st));
    long rc = hb_raw_syscall6(__NR_newfstatat, AT_FDCWD, (long)(uintptr_t)path,
                              (long)(uintptr_t)&st, 0, 0, 0);
    if (rc == 0) {
        if (out_mtime) *out_mtime = (int64_t)st.st_mtime;
        if (out_ctime) *out_ctime = (int64_t)st.st_ctime;
        return 1;
    }
    if (out_mtime) *out_mtime = -1;
    if (out_ctime) *out_ctime = -1;
    return 0;
}

void hb_probe_d6_jailbreak_chronometer(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;

    /* J6: Raw newfstatat timestamps on selinuxfs & properties_serial */
    int64_t enf_m = -1, enf_c = -1;
    int64_t cls_m = -1, cls_c = -1;
    int64_t bool_m = -1, bool_c = -1;
    int64_t pol_m = -1, pol_c = -1;
    int64_t pser_m = -1, pser_c = -1;

    int enf_ok  = d6_raw_stat("/sys/fs/selinux/enforce", &enf_m, &enf_c);
    int cls_ok  = d6_raw_stat("/sys/fs/selinux/class", &cls_m, &cls_c);
    int bool_ok = d6_raw_stat("/sys/fs/selinux/booleans", &bool_m, &bool_c);
    int pol_ok  = d6_raw_stat("/sys/fs/selinux/policy", &pol_m, &pol_c);
    int pser_ok = d6_raw_stat("/dev/__properties__/properties_serial", &pser_m, &pser_c);
    (void)cls_ok; (void)bool_ok; (void)pol_ok; (void)pser_ok; (void)pol_m; (void)pser_c;

    struct timespec ts_rt = {0, 0}, ts_bt = {0, 0}, ts_mono = {0, 0};
    clock_gettime(CLOCK_REALTIME, &ts_rt);
    clock_gettime(CLOCK_BOOTTIME, &ts_bt);
    clock_gettime(CLOCK_MONOTONIC, &ts_mono);
    int64_t boot_epoch = (int64_t)ts_rt.tv_sec - (int64_t)ts_bt.tv_sec;

    int64_t policy_ref = 0;
    if (cls_m > policy_ref) policy_ref = cls_m;
    if (bool_m > policy_ref) policy_ref = bool_m;
    if (pol_c > policy_ref) policy_ref = pol_c;

    int64_t delta_vs_policy = (enf_ok && enf_m > 0 && policy_ref > 0) ? (enf_m - policy_ref) : 0;
    int64_t delta_vs_boot   = (enf_ok && enf_m > 0 && boot_epoch > 1577836800LL) ? (enf_m - boot_epoch) : 0;

    /* Zero-FP J6 invariant:
     * 1. enforce.mtime > 2020-01-01 (stamped AFTER wall-clock sync, never untouched 0 or 1970 boot)
     * 2. enforce.mtime - max(class.mtime, booleans.mtime, policy.ctime) > 300s (invariant to later clock edits!)
     * 3. boot_epoch sanity: enforce was written > 120s AFTER cold boot! */
    int j6_hit = 0;
    if (enf_ok && enf_m > 1577836800LL && policy_ref > 0 && delta_vs_policy > 300LL &&
        (boot_epoch <= 1577836800LL || delta_vs_boot > 120LL)) {
        j6_hit = 1;
    }

    /* J7: Bionic prop_area serial counters for emulated-soft-reboot (ksud/src/soft_reboot.rs) */
    char zyg_val[32] = "", sf_val[32] = "", bc_val[32] = "";
    char last_pid[24] = "", start_pid[24] = "";
    uint32_t zyg_ser = 0, zyg_cnt = 0;
    uint32_t sf_ser = 0, sf_cnt = 0;
    uint32_t bc_ser = 0, bc_cnt = 0;
    uint32_t statsd_cnt = 0, tomb_cnt = 0, adbd_cnt = 0, mdrm_cnt = 0;
    uint32_t start_pid_cnt = 0;

    int zyg_ok    = d6_read_prop_meta("init.svc.zygote", zyg_val, sizeof(zyg_val), &zyg_ser, &zyg_cnt);
    int sf_ok     = d6_read_prop_meta("init.svc.surfaceflinger", sf_val, sizeof(sf_val), &sf_ser, &sf_cnt);
    int bc_ok     = d6_read_prop_meta("sys.boot_completed", bc_val, sizeof(bc_val), &bc_ser, &bc_cnt);
    int statsd_ok = d6_read_prop_meta("init.svc.statsd", NULL, 0, NULL, &statsd_cnt);
    int tomb_ok   = d6_read_prop_meta("init.svc.tombstoned", NULL, 0, NULL, &tomb_cnt);
    int adbd_ok   = d6_read_prop_meta("init.svc.adbd", NULL, 0, NULL, &adbd_cnt);
    int mdrm_ok   = d6_read_prop_meta("init.svc.mediadrm", NULL, 0, NULL, &mdrm_cnt);
    (void)d6_read_prop_meta("persist.sys.zygote.last_pid", last_pid, sizeof(last_pid), NULL, NULL);
    (void)d6_read_prop_meta("persist.sys.zygote.start_pid", start_pid, sizeof(start_pid), NULL, &start_pid_cnt);
    (void)adbd_ok; (void)mdrm_ok;

    /* Core non-main-class services remain untouched (cnt==0) during KSU emulated-soft-reboot (stop; start),
     * distinguishing it cleanly from any full Android userspace reboot. */
    int core_stable = ((statsd_ok && statsd_cnt == 0) || (tomb_ok && tomb_cnt == 0));
    int j7_hard = (zyg_ok && sf_ok && zyg_cnt >= 3 && sf_cnt >= 3 && bc_ok && bc_cnt >= 1 && core_stable) ? 1 : 0;
    int j7_soft = (!j7_hard && zyg_ok && sf_ok && zyg_cnt >= 3 && sf_cnt >= 3 && core_stable) ? 1 : 0;

    char ev[350] = "";
    size_t elen = 0;
    if (j6_hit) {
        elen = hb_sb_appendf(ev, sizeof(ev), elen,
            "J6 /sys/fs/selinux/enforce mtime=%lld (+%llds vs policy=%lld, +%llds vs boot=%lld); ",
            (long long)enf_m, (long long)delta_vs_policy, (long long)policy_ref,
            (long long)delta_vs_boot, (long long)boot_epoch);
    }
    if (j7_hard || j7_soft) {
        elen = hb_sb_appendf(ev, sizeof(ev), elen,
            "J7 soft_reboot prop serials: zygote=%u sf=%u boot_completed=%u (statsd=%u tomb=%u ppid=%d); ",
            zyg_cnt, sf_cnt, bc_cnt, statsd_cnt, tomb_cnt, rep->ppid);
    }
    if (elen == 0) {
        snprintf(ev, sizeof(ev),
            "enforce(ok=%d,m=%lld,ref=%lld,dPol=%lld,dBoot=%lld) svcCnt(zyg=%u,sf=%u,bc=%u,st=%u,tb=%u)",
            enf_ok, (long long)enf_m, (long long)policy_ref,
            (long long)delta_vs_policy, (long long)delta_vs_boot,
            zyg_cnt, sf_cnt, bc_cnt, statsd_cnt, tomb_cnt);
    }

    char raw[1024] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
            "{\"j6Hit\":%s,\"j7Hard\":%s,\"j7Soft\":%s,"
            "\"enforceStatOk\":%s,\"enforceMtime\":%lld,\"enforceCtime\":%lld,"
            "\"classMtime\":%lld,\"booleansMtime\":%lld,\"policyCtime\":%lld,\"propSerialMtime\":%lld,"
            "\"bootEpoch\":%lld,\"deltaVsPolicySec\":%lld,\"deltaVsBootSec\":%lld,"
            "\"zygoteVal\":\"%s\",\"zygoteCnt\":%u,\"sfVal\":\"%s\",\"sfCnt\":%u,"
            "\"bootCompVal\":\"%s\",\"bootCompCnt\":%u,"
            "\"statsdCnt\":%u,\"tombstonedCnt\":%u,\"adbdCnt\":%u,\"mediadrmCnt\":%u,"
            "\"coreStable\":%s,\"ppid\":%d,\"miuiZygoteLastPid\":\"%s\",\"miuiZygoteStartPid\":\"%s\",\"miuiZygoteStartCnt\":%u}",
            j6_hit ? "true" : "false", j7_hard ? "true" : "false", j7_soft ? "true" : "false",
            enf_ok ? "true" : "false", (long long)enf_m, (long long)enf_c,
            (long long)cls_m, (long long)bool_m, (long long)pol_c, (long long)pser_m,
            (long long)boot_epoch, (long long)delta_vs_policy, (long long)delta_vs_boot,
            zyg_val, zyg_cnt, sf_val, sf_cnt, bc_val, bc_cnt,
            statsd_cnt, tomb_cnt, adbd_cnt, mdrm_cnt,
            core_stable ? "true" : "false", rep->ppid, last_pid, start_pid, start_pid_cnt);
    }

    /* J6 (enforce.mtime cliff) stays strict Tier 1 (+70); standalone J7 (without J6) is Tier 2 (+35)
     * so a rare clean-device SurfaceFlinger/system_server watchdog recovery never FPs as Tier-1 root! */
    uint64_t dur = hb_monotonic_us() - t0;
    if (j6_hit) {
        char sum[220];
        if (j7_hard || j7_soft) {
            snprintf(sum, sizeof(sum),
                "Policy timestamp cliff + soft-reboot generation anomaly: enforce.mtime +%llds after policy (zygote=%u, sf=%u, bc=%u)",
                (long long)delta_vs_policy, zyg_cnt, sf_cnt, bc_cnt);
        } else {
            snprintf(sum, sizeof(sum),
                "Policy node late-modification cliff: /sys/fs/selinux/enforce mtime +%llds after policy (+%llds after boot)",
                (long long)delta_vs_policy, (long long)delta_vs_boot);
        }
        hb_add_finding_ex(rep, "D6", "ksu_jailbreak_chronometer", "ksu_abi",
                          "策略节点时间戳断层与服务软重启代际",
                          1, 70, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_DETECTED,
                          sum, ev, raw[0] ? raw : NULL);
    } else if (j7_hard || j7_soft) {
        char sum[220];
        snprintf(sum, sizeof(sum),
            "Suspicious soft-reboot pattern (J7): init.svc.zygote(cnt=%u) & surfaceflinger(cnt=%u) boot_completed(cnt=%u)",
            zyg_cnt, sf_cnt, bc_cnt);
        hb_add_finding_ex(rep, "D6", "ksu_jailbreak_chronometer", "ksu_abi",
                          "策略节点时间戳断层与服务软重启代际",
                          2, 35, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_SUSPICIOUS,
                          sum, ev, raw[0] ? raw : NULL);
    } else {
        hb_add_finding_ex(rep, "D6", "ksu_jailbreak_chronometer", "ksu_abi",
                          "策略节点时间戳断层与服务软重启代际",
                          1, 0, 0, HB_ISO_IN_PROC, dur, HB_VERDICT_CLEAN,
                          "selinux/enforce 时间戳与 init.svc.zygote/surfaceflinger 启动代际均符合原生冷启动",
                          ev, raw[0] ? raw : NULL);
    }
}

/* ============================================================================
 * [B14] TSY-H1: Tosya find_user <10000 Threshold Step-Function Oracle (Tier 2)
 *
 * Targets Tosya's fast-path branch (hooks_asm.S: cmp w0, #10000; b.lo .Lfu_orig)
 * vs constant-shape tosya_find_user_ruled() (RCU + policy_lookup_slow + orig).
 * Runs in a disposable zero-malloc fork() child pinned to a single online CPU
 * (preferring CPU 0) using symmetric ABBA interleaved batches across 4 pairs
 * of verified non-existent (-ESRCH) UIDs:
 *   - ctrl_lo: 8998 -> 9998   (both <10000, must be flat)
 *   - ctrl_hi: 19997 -> 19998 (both >=10000, must be flat)
 *   - X1:      9998 -> 19998  (crosses 10000 threshold, positive step)
 *   - X2:      9997 -> 19997  (independent cross-10000 pair, positive step)
 *
 * Strictly separates Tosya from fgetpriority:
 *   1. Pre-flight gate requires otherAppVisible >= 2 (fgetpriority blocks all
 *      sibling UIDs -> otherAppVisible == 0, handled exclusively by B6!).
 *   2. Positive step sign (>= +8ns & >= +5%) opposes fgetpriority's short-circuit
 *      (which skips orig_find_user() and yields <= 0ns delta).
 *   3. All 3/3 consecutive rounds must satisfy flatness, SNR >= 3.5x, and X1/X2 symmetry.
 * ============================================================================ */
typedef struct {
    double d_clo;
    double d_chi;
    double base_x1;
    double d_x1;
    double pct_x1;
    double base_x2;
    double d_x2;
    double pct_x2;
    int pass;
} hb_b14_round_t;

typedef struct {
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
} hb_b14_res_t;

static inline double hb_b14_fabs(double v) {
    return v < 0.0 ? -v : v;
}

static inline uint64_t hb_b14_mono_raw_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void hb_b14_sort_ll(long long *arr, int n) {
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

static long hb_b14_pick_absent_uid(long start_u, long min_u, long skip1, long skip2) {
    for (long u = start_u; u >= min_u; u--) {
        if (u == 9999L || u == skip1 || u == skip2) continue;
        if (hb_raw_syscall6(__NR_getpriority, PRIO_USER, u, 0, 0, 0, 0) == -ESRCH) {
            return u;
        }
    }
    return -1L;
}

static int hb_b14_measure_abba(long uA, long uB, uint64_t deadline_ns,
                               double *out_p50_a, double *out_p50_diff) {
    enum { ITERS = 160, BATCH = 32 };
    long long ta[ITERS];
    long long df[ITERS];
    for (int i = 0; i < ITERS; i++) {
        if ((i & 15) == 0 && hb_b14_mono_raw_ns() > deadline_ns) {
            return -1;
        }
        uint64_t t0 = hb_b14_mono_raw_ns();
        for (int k = 0; k < BATCH; k++) {
            (void)hb_raw_syscall6(__NR_getpriority, PRIO_USER, uA, 0, 0, 0, 0);
        }
        uint64_t t1 = hb_b14_mono_raw_ns();
        for (int k = 0; k < BATCH; k++) {
            (void)hb_raw_syscall6(__NR_getpriority, PRIO_USER, uB, 0, 0, 0, 0);
        }
        uint64_t t2 = hb_b14_mono_raw_ns();
        for (int k = 0; k < BATCH; k++) {
            (void)hb_raw_syscall6(__NR_getpriority, PRIO_USER, uB, 0, 0, 0, 0);
        }
        uint64_t t3 = hb_b14_mono_raw_ns();
        for (int k = 0; k < BATCH; k++) {
            (void)hb_raw_syscall6(__NR_getpriority, PRIO_USER, uA, 0, 0, 0, 0);
        }
        uint64_t t4 = hb_b14_mono_raw_ns();

        long long dA = (long long)((t1 - t0) + (t4 - t3));
        long long dB = (long long)((t2 - t1) + (t3 - t2));
        ta[i] = dA;
        df[i] = dB - dA;
    }
    hb_b14_sort_ll(ta, ITERS);
    hb_b14_sort_ll(df, ITERS);
    const double denom = (double)(2 * BATCH);
    *out_p50_a = (double)ta[ITERS / 2] / denom;
    *out_p50_diff = (double)df[ITERS / 2] / denom;
    return 0;
}

void hb_probe_b14_tosya_find_user_step(hb_ctx_t *ctx) {
    uint64_t t0 = hb_monotonic_us();
    hb_native_report_t *rep = ctx->rep;

    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        hb_add_finding_ex(rep, "B14", "tosya_find_user_step", "ksu_abi",
                          "用户优先级查询跨阈值响应阶跃异常",
                          2, 0, 4, HB_ISO_FORK, hb_monotonic_us() - t0, HB_VERDICT_UNAVAILABLE,
                          "pipe2 失败，跳过优先级边界阶跃校验", "pipe2 failed", NULL);
        return;
    }

    int my_uid = rep->uid;
    int user_id = rep->user_id;
    pid_t pid = fork();
    if (pid == 0) {
        /* Disposable child: ZERO malloc/free/stdio calls! Stack + raw syscalls only. */
        hb_raw_syscall6(__NR_close, pfd[0], 0, 0, 0, 0, 0);
        hb_b14_res_t res;
        memset(&res, 0, sizeof(res));
        res.pinned_cpu = -1;

        /* Prefer pinning to CPU 0 (always-online little core with clean +10..17% SNR),
         * falling back to the lowest online CPU in our affinity mask. */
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
        long u_base = (long)user_id * 100000L + 10000L;
        for (long u = u_base; u < u_base + 600L; u++) {
            if (u == (long)my_uid) continue;
            if (hb_raw_syscall6(__NR_getpriority, PRIO_USER, u, 0, 0, 0, 0) >= 0) {
                res.other_app_vis++;
            }
        }
        if (res.other_app_vis < 2) {
            res.ok = 1;
            res.blanket_blocked = 1;
            (void)hb_raw_syscall6(__NR_write, pfd[1], (long)(uintptr_t)&res, sizeof(res), 0, 0, 0);
            hb_raw_syscall6(__NR_close, pfd[1], 0, 0, 0, 0, 0);
            _exit(0);
        }

        /* Gate 2: pick 5 dynamically verified non-existent (-ESRCH) UIDs */
        res.u_lo0 = hb_b14_pick_absent_uid(8998L, 8000L, -1L, -1L);
        res.u_lo1 = hb_b14_pick_absent_uid(9998L, 9100L, res.u_lo0, -1L);
        res.u_lo2 = hb_b14_pick_absent_uid(res.u_lo1 > 9100L ? res.u_lo1 - 1L : 9997L, 9100L, res.u_lo0, res.u_lo1);
        res.u_hi1 = hb_b14_pick_absent_uid(19998L, 19000L, -1L, -1L);
        res.u_hi2 = hb_b14_pick_absent_uid(res.u_hi1 > 19000L ? res.u_hi1 - 1L : 19997L, 19000L, res.u_hi1, -1L);

        if (res.u_lo0 < 0 || res.u_lo1 < 0 || res.u_lo2 < 0 || res.u_hi1 < 0 || res.u_hi2 < 0) {
            res.ok = 0;
            (void)hb_raw_syscall6(__NR_write, pfd[1], (long)(uintptr_t)&res, sizeof(res), 0, 0, 0);
            hb_raw_syscall6(__NR_close, pfd[1], 0, 0, 0, 0, 0);
            _exit(0);
        }

        /* Pre-calibration: measure 64 getpriority calls to detect slow userspace interception
         * (e.g. SECCOMP_RET_USER_NOTIF taking ~175us/call) and prevent multi-second stalls. */
        uint64_t cal_t0 = hb_b14_mono_raw_ns();
        for (int c = 0; c < 64; c++) {
            (void)hb_raw_syscall6(__NR_getpriority, PRIO_USER, res.u_lo0, 0, 0, 0, 0);
        }
        uint64_t cal_t1 = hb_b14_mono_raw_ns();
        res.cal_ns_per_call = (double)(cal_t1 - cal_t0) / 64.0;
        if (res.cal_ns_per_call > 8000.0) {
            res.slow_intercept_aborted = 1;
            res.ok = 1;
            (void)hb_raw_syscall6(__NR_write, pfd[1], (long)(uintptr_t)&res, sizeof(res), 0, 0, 0);
            hb_raw_syscall6(__NR_close, pfd[1], 0, 0, 0, 0, 0);
            _exit(0);
        }

        /* Stabilize DVFS frequency and warm icache/dcache */
        for (int w = 0; w < 1500; w++) {
            (void)hb_raw_syscall6(__NR_getpriority, PRIO_USER, res.u_lo0, 0, 0, 0, 0);
        }

        /* 3 independent consecutive rounds of 4-pair ABBA step detection (1.5s hard wall-clock cap) */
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
        (void)hb_raw_syscall6(__NR_write, pfd[1], (long)(uintptr_t)&res, sizeof(res), 0, 0, 0);
        hb_raw_syscall6(__NR_close, pfd[1], 0, 0, 0, 0, 0);
        _exit(0);
    }

    hb_raw_syscall6(__NR_close, pfd[1], 0, 0, 0, 0, 0);
    hb_b14_res_t res;
    memset(&res, 0, sizeof(res));
    ssize_t got = 0;
    if (pid > 0) {
        while (got < (ssize_t)sizeof(res)) {
            long r = hb_raw_syscall6(__NR_read, pfd[0], (long)(uintptr_t)((uint8_t *)&res + got),
                                     sizeof(res) - (size_t)got, 0, 0, 0);
            if (r <= 0) break;
            got += r;
        }
        int st = 0;
        (void)waitpid(pid, &st, 0);
    }
    hb_raw_syscall6(__NR_close, pfd[0], 0, 0, 0, 0, 0);
    uint64_t dur = hb_monotonic_us() - t0;

    if (pid < 0 || got != (ssize_t)sizeof(res) || !res.ok) {
        hb_add_finding_ex(rep, "B14", "tosya_find_user_step", "ksu_abi",
                          "用户优先级查询跨阈值响应阶跃异常",
                          2, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_UNAVAILABLE,
                          "隔离子进程未完成采样，跳过优先级边界阶跃校验",
                          "fork/pipe incomplete", NULL);
        return;
    }

    /* Compute 3-round medians for concise summary & telemetry */
    double med_clo = res.rounds[1].d_clo, med_chi = res.rounds[1].d_chi;
    double med_x1 = res.rounds[1].d_x1, med_p1 = res.rounds[1].pct_x1;
    double med_x2 = res.rounds[1].d_x2, med_p2 = res.rounds[1].pct_x2;
    if (!res.blanket_blocked) {
        /* Sort 3-element medians via simple middle-of-three */
        double x1s[3] = { res.rounds[0].d_x1, res.rounds[1].d_x1, res.rounds[2].d_x1 };
        double p1s[3] = { res.rounds[0].pct_x1, res.rounds[1].pct_x1, res.rounds[2].pct_x1 };
        double x2s[3] = { res.rounds[0].d_x2, res.rounds[1].d_x2, res.rounds[2].d_x2 };
        double p2s[3] = { res.rounds[0].pct_x2, res.rounds[1].pct_x2, res.rounds[2].pct_x2 };
        for (int a = 0; a < 2; a++) {
            for (int b = a + 1; b < 3; b++) {
                if (x1s[a] > x1s[b]) { double t = x1s[a]; x1s[a] = x1s[b]; x1s[b] = t; t = p1s[a]; p1s[a] = p1s[b]; p1s[b] = t; }
                if (x2s[a] > x2s[b]) { double t = x2s[a]; x2s[a] = x2s[b]; x2s[b] = t; t = p2s[a]; p2s[a] = p2s[b]; p2s[b] = t; }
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
                 res.pinned_cpu, res.other_app_vis, res.cal_ns_per_call,
                 res.slow_intercept_aborted, res.timed_out);
    } else {
        snprintf(ev, sizeof(ev),
                 "cpu=%d otherVis=%d cal=%.1fns pass=%d/3 | ctrl(lo=%+.1fns,hi=%+.1fns) | X1(%ld->%ld:%+.1fns/%+.1f%%) X2(%ld->%ld:%+.1fns/%+.1f%%)",
                 res.pinned_cpu, res.other_app_vis, res.cal_ns_per_call, res.pass_rounds,
                 med_clo, med_chi,
                 res.u_lo1, res.u_hi1, med_x1, med_p1,
                 res.u_lo2, res.u_hi2, med_x2, med_p2);
    }

    char raw[1200] = "";
    if (ctx->opts.flags & HB_OPT_RAW_EVIDENCE) {
        snprintf(raw, sizeof(raw),
            "{\"pinnedCpu\":%d,\"otherAppVisible\":%d,\"blanketGateBlocked\":%s,"
            "\"calNsPerCall\":%.2f,\"slowInterceptAborted\":%s,\"timedOut\":%s,\"passRounds\":%d,"
            "\"uids\":[%ld,%ld,%ld,%ld,%ld],"
            "\"r1\":{\"ctrlLoNs\":%.2f,\"ctrlHiNs\":%.2f,\"baseX1Ns\":%.2f,\"dX1Ns\":%.2f,\"pctX1\":%.2f,\"baseX2Ns\":%.2f,\"dX2Ns\":%.2f,\"pctX2\":%.2f,\"pass\":%d},"
            "\"r2\":{\"ctrlLoNs\":%.2f,\"ctrlHiNs\":%.2f,\"baseX1Ns\":%.2f,\"dX1Ns\":%.2f,\"pctX1\":%.2f,\"baseX2Ns\":%.2f,\"dX2Ns\":%.2f,\"pctX2\":%.2f,\"pass\":%d},"
            "\"r3\":{\"ctrlLoNs\":%.2f,\"ctrlHiNs\":%.2f,\"baseX1Ns\":%.2f,\"dX1Ns\":%.2f,\"pctX1\":%.2f,\"baseX2Ns\":%.2f,\"dX2Ns\":%.2f,\"pctX2\":%.2f,\"pass\":%d}}",
            res.pinned_cpu, res.other_app_vis, res.blanket_blocked ? "true" : "false",
            res.cal_ns_per_call, res.slow_intercept_aborted ? "true" : "false",
            res.timed_out ? "true" : "false", res.pass_rounds,
            res.u_lo0, res.u_lo1, res.u_lo2, res.u_hi1, res.u_hi2,
            res.rounds[0].d_clo, res.rounds[0].d_chi, res.rounds[0].base_x1, res.rounds[0].d_x1, res.rounds[0].pct_x1,
            res.rounds[0].base_x2, res.rounds[0].d_x2, res.rounds[0].pct_x2, res.rounds[0].pass,
            res.rounds[1].d_clo, res.rounds[1].d_chi, res.rounds[1].base_x1, res.rounds[1].d_x1, res.rounds[1].pct_x1,
            res.rounds[1].base_x2, res.rounds[1].d_x2, res.rounds[1].pct_x2, res.rounds[1].pass,
            res.rounds[2].d_clo, res.rounds[2].d_chi, res.rounds[2].base_x1, res.rounds[2].d_x1, res.rounds[2].pct_x1,
            res.rounds[2].base_x2, res.rounds[2].d_x2, res.rounds[2].pct_x2, res.rounds[2].pass);
    }

    if (res.blanket_blocked) {
        char sum[216];
        snprintf(sum, sizeof(sum),
                 "全局同级应用 UID 不可见 (otherAppVis=%d)，属全局优先级拦截（已由 B6 检出）或空沙盒，跳过选择性阶跃判定",
                 res.other_app_vis);
        hb_add_finding_ex(rep, "B14", "tosya_find_user_step", "ksu_abi",
                          "用户优先级查询跨阈值响应阶跃异常",
                          2, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_CLEAN,
                          sum, ev, raw[0] ? raw : NULL);
    } else if (res.slow_intercept_aborted || res.timed_out) {
        char sum[224];
        snprintf(sum, sizeof(sum),
                 "单次 getpriority 延迟过高 (%.1f us/call)，超出纳秒级跨阈值阶跃测量区间并触发耗时保护（相关拦截交由 B6 判定）",
                 res.cal_ns_per_call / 1000.0);
        hb_add_finding_ex(rep, "B14", "tosya_find_user_step", "ksu_abi",
                          "用户优先级查询跨阈值响应阶跃异常",
                          2, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_CLEAN,
                          sum, ev, raw[0] ? raw : NULL);
    } else if (res.pass_rounds == 3) {
        char sum[216];
        snprintf(sum, sizeof(sum),
                 "getpriority 在 UID 10000 边界出现选择性正向响应阶跃 (3/3 轮): X1 %+.1fns (%+.1f%%), X2 %+.1fns (%+.1f%%), 可见同级 UID=%d",
                 med_x1, med_p1, med_x2, med_p2, res.other_app_vis);
        hb_add_finding_ex(rep, "B14", "tosya_find_user_step", "ksu_abi",
                          "用户优先级查询跨阈值响应阶跃异常",
                          2, 35, 4, HB_ISO_FORK, dur, HB_VERDICT_SUSPICIOUS,
                          sum, ev, raw[0] ? raw : NULL);
    } else {
        hb_add_finding_ex(rep, "B14", "tosya_find_user_step", "ksu_abi",
                          "用户优先级查询跨阈值响应阶跃异常",
                          2, 0, 4, HB_ISO_FORK, dur, HB_VERDICT_CLEAN,
                          "getpriority(-ESRCH) 在 UID 10000 边界无选择性正向响应阶跃异常",
                          ev, raw[0] ? raw : NULL);
    }
}
