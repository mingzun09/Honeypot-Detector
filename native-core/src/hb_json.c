#include "hb_internal.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    int oom;
} jb_t;

static void jb_reserve(jb_t *jb, size_t extra) {
    if (jb->oom) return;
    if (jb->len + extra + 1 <= jb->cap) return;
    size_t ncap = jb->cap ? jb->cap * 2 : 16384;
    while (ncap < jb->len + extra + 1) ncap *= 2;
    char *nb = (char *)realloc(jb->buf, ncap);
    if (!nb) {
        jb->oom = 1;
        return;
    }
    jb->buf = nb;
    jb->cap = ncap;
}

static void jb_append_raw(jb_t *jb, const char *data, size_t n) {
    if (jb->oom || !data || n == 0) return;
    jb_reserve(jb, n);
    if (jb->oom) return;
    memcpy(jb->buf + jb->len, data, n);
    jb->len += n;
    jb->buf[jb->len] = '\0';
}

static void jb_fmt(jb_t *jb, const char *fmt, ...) {
    if (jb->oom) return;
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return;
    }
    jb_reserve(jb, (size_t)n);
    if (!jb->oom) {
        vsnprintf(jb->buf + jb->len, jb->cap - jb->len, fmt, ap2);
        jb->len += (size_t)n;
    }
    va_end(ap2);
}

/* Strict RFC 8259 + Modified UTF-8 safe JSON string escaping.
 * All non-ASCII code points (and any invalid/truncated UTF-8 bytes) are encoded as
 * pure-ASCII \uXXXX escapes (with UTF-16 surrogate pairs for U+10000..U+10FFFF),
 * guaranteeing valid JSON and preventing ART NewStringUTF SIGABRT on truncated UTF-8. */
static size_t decode_utf8_cp(const unsigned char *p, uint32_t *out_cp) {
    unsigned char c0 = p[0];
    if (c0 < 0x80u) {
        *out_cp = c0;
        return 1;
    }
    if ((c0 & 0xE0u) == 0xC0u && (p[1] & 0xC0u) == 0x80u) {
        uint32_t cp = ((uint32_t)(c0 & 0x1Fu) << 6) | (uint32_t)(p[1] & 0x3Fu);
        if (cp >= 0x80u) { *out_cp = cp; return 2; }
    } else if ((c0 & 0xF0u) == 0xE0u && (p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u) {
        uint32_t cp = ((uint32_t)(c0 & 0x0Fu) << 12) | ((uint32_t)(p[1] & 0x3Fu) << 6) | (uint32_t)(p[2] & 0x3Fu);
        if (cp >= 0x800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) { *out_cp = cp; return 3; }
    } else if ((c0 & 0xF8u) == 0xF0u && (p[1] & 0xC0u) == 0x80u &&
               (p[2] & 0xC0u) == 0x80u && (p[3] & 0xC0u) == 0x80u) {
        uint32_t cp = ((uint32_t)(c0 & 0x07u) << 18) | ((uint32_t)(p[1] & 0x3Fu) << 12) |
                      ((uint32_t)(p[2] & 0x3Fu) << 6) | (uint32_t)(p[3] & 0x3Fu);
        if (cp >= 0x10000u && cp <= 0x10FFFFu) { *out_cp = cp; return 4; }
    }
    *out_cp = c0;
    return 1;
}

void hb_json_escape_str(const char *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    size_t j = 0;
    if (src) {
        const unsigned char *p = (const unsigned char *)src;
        while (*p && j + 1 < dst_cap) {
            uint32_t cp = 0;
            size_t adv = decode_utf8_cp(p, &cp);
            if (adv == 1 && cp < 0x80u) {
                if (cp == '"' || cp == '\\') {
                    if (j + 2 >= dst_cap) break;
                    dst[j++] = '\\'; dst[j++] = (char)cp;
                } else if (cp == '\n') {
                    if (j + 2 >= dst_cap) break;
                    dst[j++] = '\\'; dst[j++] = 'n';
                } else if (cp == '\r') {
                    if (j + 2 >= dst_cap) break;
                    dst[j++] = '\\'; dst[j++] = 'r';
                } else if (cp == '\t') {
                    if (j + 2 >= dst_cap) break;
                    dst[j++] = '\\'; dst[j++] = 't';
                } else if (cp == '\b') {
                    if (j + 2 >= dst_cap) break;
                    dst[j++] = '\\'; dst[j++] = 'b';
                } else if (cp == '\f') {
                    if (j + 2 >= dst_cap) break;
                    dst[j++] = '\\'; dst[j++] = 'f';
                } else if (cp >= 0x20u && cp < 0x7fu) {
                    dst[j++] = (char)cp;
                } else {
                    if (j + 6 >= dst_cap) break;
                    snprintf(dst + j, dst_cap - j, "\\u%04x", (unsigned)cp);
                    j += 6;
                }
            } else if (cp <= 0xFFFFu) {
                if (j + 6 >= dst_cap) break;
                snprintf(dst + j, dst_cap - j, "\\u%04x", (unsigned)cp);
                j += 6;
            } else {
                if (j + 12 >= dst_cap) break;
                uint32_t v = cp - 0x10000u;
                unsigned hi = 0xD800u + (v >> 10);
                unsigned lo = 0xDC00u + (v & 0x3FFu);
                snprintf(dst + j, dst_cap - j, "\\u%04x\\u%04x", hi, lo);
                j += 12;
            }
            p += adv;
        }
    }
    dst[j] = '\0';
}

static void jb_str(jb_t *jb, const char *s) {
    jb_append_raw(jb, "\"", 1);
    if (s) {
        const unsigned char *p = (const unsigned char *)s;
        while (*p) {
            uint32_t cp = 0;
            size_t adv = decode_utf8_cp(p, &cp);
            if (adv == 1 && cp < 0x80u) {
                if (cp == '"' || cp == '\\') jb_fmt(jb, "\\%c", (char)cp);
                else if (cp == '\n') jb_append_raw(jb, "\\n", 2);
                else if (cp == '\r') jb_append_raw(jb, "\\r", 2);
                else if (cp == '\t') jb_append_raw(jb, "\\t", 2);
                else if (cp == '\b') jb_append_raw(jb, "\\b", 2);
                else if (cp == '\f') jb_append_raw(jb, "\\f", 2);
                else if (cp >= 0x20u && cp < 0x7fu) jb_append_raw(jb, (const char *)p, 1);
                else jb_fmt(jb, "\\u%04x", (unsigned)cp);
            } else if (cp <= 0xFFFFu) {
                jb_fmt(jb, "\\u%04x", (unsigned)cp);
            } else {
                uint32_t v = cp - 0x10000u;
                unsigned hi = 0xD800u + (v >> 10);
                unsigned lo = 0xDC00u + (v & 0x3FFu);
                jb_fmt(jb, "\\u%04x\\u%04x", hi, lo);
            }
            p += adv;
        }
    }
    jb_append_raw(jb, "\"", 1);
}

static const char *vstr(hb_verdict_t v) {
    switch (v) {
        case HB_VERDICT_CLEAN:      return "CLEAN";
        case HB_VERDICT_SUSPICIOUS: return "SUSPICIOUS";
        case HB_VERDICT_DETECTED:   return "DETECTED";
        default:                    return "UNAVAILABLE";
    }
}

static const char *isostr(hb_iso_mode_t m) {
    switch (m) {
        case HB_ISO_IN_PROC:  return "in_proc";
        case HB_ISO_FORK:     return "fork_child";
        case HB_ISO_PROC_SVC: return "isolated_svc";
        case HB_ISO_LATCHED:  return "latched";
        default:              return "in_proc";
    }
}

char *hb_native_report_to_json_alloc(const hb_native_report_t *rep) {
    if (!rep) return NULL;
    jb_t jb = { NULL, 0, 0, 0 };
    jb_reserve(&jb, 16384);
    if (jb.oom) return NULL;
    jb.buf[0] = '\0';

    jb_fmt(&jb, "{\n");
    jb_fmt(&jb, "  \"process\": {\"pid\":%d,\"ppid\":%d,\"uid\":%d,\"userId\":%d,"
                "\"seccompMode\":%d,\"seccompFilters\":%d,\"tracerPid\":%d,"
                "\"pageSize\":%zu,\"kernelMajor\":%d,\"kernelMinor\":%d,"
                "\"hasPaca\":%s,\"hasBti\":%s,\"hasMte\":%s,\"hasGpuOrWebview\":%s,"
                "\"selinuxCtx\":",
           rep->pid, rep->ppid, rep->uid, rep->user_id,
           rep->seccomp_mode, rep->seccomp_filters, rep->tracer_pid,
           rep->page_size, rep->kernel_major, rep->kernel_minor,
           rep->has_paca ? "true" : "false",
           rep->has_bti ? "true" : "false",
           rep->has_mte ? "true" : "false",
           rep->has_gpu_or_webview ? "true" : "false");
    jb_str(&jb, rep->selinux_ctx);
    jb_fmt(&jb, ",\"unameRelease\":"); jb_str(&jb, rep->uname_release);
    jb_fmt(&jb, "},\n");

    jb_fmt(&jb, "  \"metrics\": {\n");
    jb_fmt(&jb, "    \"mountinfoLines\":%d,\"mountsLines\":%d,\"mountstatsLines\":%d,\"mountstatsErrno\":%d,"
                "\"roMountLines\":%d,\"roMountHash\":\"0x%08x\","
                "\"mountOrphans\":%d,\"mountHoles\":%d,\n",
           rep->mountinfo_lines, rep->mounts_lines, rep->mountstats_lines, rep->mountstats_errno,
           rep->ro_mount_lines, rep->ro_mount_hash,
           rep->mount_orphans, rep->mount_holes);
    jb_fmt(&jb, "    \"roFilesScanned\":%d,\"roDirsScanned\":%d,\"hiddenMountHits\":%d,"
                "\"erofsRedirectHits\":%d,\"dpathLeakHits\":%d,\"direntAnomalyHits\":%d,"
                "\"renameat2Hits\":%d,\"mmapWOkHits\":%d,\"propDiffHits\":%d,\n",
           rep->ro_files_scanned, rep->ro_dirs_scanned, rep->hidden_mount_hits,
           rep->erofs_redirect_hits, rep->dpath_leak_hits, rep->dirent_anomaly_hits,
           rep->renameat2_hits, rep->mmap_w_ok_hits, rep->prop_diff_hits);
    jb_fmt(&jb, "    \"abiOracleAnomalies\":%d,\"prioSysVisible\":%d,\"prioAppVisible\":%d,\"selinuxEnforcing\":%s,\n",
           rep->abi_oracle_anomalies, rep->prio_sys_visible, rep->prio_app_visible,
           rep->selinux_enforcing_verified ? "true" : "false");
    jb_fmt(&jb, "    \"elfLibsChecked\":%d,\"elfTextTamper\":%d,\"elfGotHook\":%d,\n",
           rep->elf_libs_checked, rep->elf_text_tamper_hits, rep->elf_got_hook_hits);
    jb_fmt(&jb, "    \"smapsRxDirty\":%d,\"smapsRelroCow\":%d,\"smapsBtiMissing\":%d,"
                "\"smapsAnonExec\":%d,\"smapsVmaSplits\":%d,\"atexitAnomalies\":%d,"
                "\"suspFd\":%d,\"suspThreads\":%d\n",
           rep->smaps_rx_dirty_hits, rep->smaps_relro_cow_hits, rep->smaps_bti_missing_hits,
           rep->smaps_anon_exec_hits, rep->smaps_vma_split_hits, rep->atexit_anomaly_hits,
           rep->suspicious_fd_hits, rep->suspicious_thread_hits);
    jb_fmt(&jb, "  },\n");

    jb_fmt(&jb, "  \"domains\": {\n");
    jb_fmt(&jb, "    \"ksu\": {\"verdict\":"); jb_str(&jb, vstr(rep->ksu_verdict));
    jb_fmt(&jb, ",\"tier1Hits\":%d,\"score\":%d,\"summary\":", rep->ksu_tier1_hits, rep->ksu_score);
    jb_str(&jb, rep->ksu_summary); jb_fmt(&jb, "},\n");
    jb_fmt(&jb, "    \"zygisk\": {\"verdict\":"); jb_str(&jb, vstr(rep->zygisk_verdict));
    jb_fmt(&jb, ",\"tier1Hits\":%d,\"score\":%d,\"summary\":", rep->zygisk_tier1_hits, rep->zygisk_score);
    jb_str(&jb, rep->zygisk_summary); jb_fmt(&jb, "}\n");
    jb_fmt(&jb, "  },\n");

    jb_fmt(&jb, "  \"findings\": [\n");
    for (int i = 0; i < rep->finding_count; i++) {
        const hb_finding_t *f = &rep->findings[i];
        jb_fmt(&jb, "    {\"code\":"); jb_str(&jb, f->code);
        jb_fmt(&jb, ",\"id\":"); jb_str(&jb, f->id);
        jb_fmt(&jb, ",\"domain\":"); jb_str(&jb, f->domain);
        jb_fmt(&jb, ",\"title\":"); jb_str(&jb, f->title);
        jb_fmt(&jb, ",\"tier\":%d,\"score\":%d,\"phase\":%d,\"isolation\":",
               f->tier, f->score, f->phase);
        jb_str(&jb, isostr(f->iso_mode));
        jb_fmt(&jb, ",\"durationUs\":%llu,\"verdict\":", (unsigned long long)f->duration_us);
        jb_str(&jb, vstr(f->verdict));
        jb_fmt(&jb, ",\"summary\":"); jb_str(&jb, f->summary);
        jb_fmt(&jb, ",\"evidence\":"); jb_str(&jb, f->evidence);
        if (f->raw_len > 0 && rep->raw_arena && f->raw_off + f->raw_len <= rep->raw_arena_len) {
            jb_fmt(&jb, ",\"rawEvidence\":");
            jb_append_raw(&jb, rep->raw_arena + f->raw_off, f->raw_len);
        }
        jb_fmt(&jb, "}%s\n", (i + 1 < rep->finding_count) ? "," : "");
    }
    jb_fmt(&jb, "  ],\n");

    jb_fmt(&jb, "  \"overall\": {\"verdict\":"); jb_str(&jb, vstr(rep->overall_verdict));
    jb_fmt(&jb, ",\"tier1Hits\":%d,\"score\":%d,\"summary\":", rep->total_tier1_hits, rep->total_score);
    jb_str(&jb, rep->overall_summary); jb_fmt(&jb, "}\n");
    jb_fmt(&jb, "}\n");

    if (jb.oom) {
        free(jb.buf);
        return NULL;
    }
    return jb.buf;
}

int hb_native_report_to_json(const hb_native_report_t *rep, char *buf, size_t buf_size) {
    if (!rep || !buf || buf_size == 0) return -1;
    char *dyn = hb_native_report_to_json_alloc(rep);
    if (!dyn) {
        buf[0] = '\0';
        return -1;
    }
    size_t n = strlen(dyn);
    if (n >= buf_size) n = buf_size - 1;
    memcpy(buf, dyn, n);
    buf[n] = '\0';
    free(dyn);
    return (int)n;
}
