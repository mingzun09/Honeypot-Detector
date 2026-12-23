#define _GNU_SOURCE
#include "hb_probe.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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
        case HB_ISO_FORK:     return "fork";
        case HB_ISO_PROC_SVC: return "svc";
        case HB_ISO_LATCHED:  return "latch";
        default:              return "in_proc";
    }
}

static void print_report(const hb_native_report_t *rep, int show_raw) {
    printf("====================================================================================================\n");
    printf("HONEYPOT DETECTOR v2.0 (Native Core — Consolidated + Segmented Pipeline, Android 13-18)\n");
    printf("====================================================================================================\n");
    printf("PID=%d PPID=%d UID=%d(user=%d) Seccomp=%d(filters=%d) TracerPid=%d Page=%zu Kernel=%d.%d\n",
           rep->pid, rep->ppid, rep->uid, rep->user_id, rep->seccomp_mode, rep->seccomp_filters,
           rep->tracer_pid, rep->page_size, rep->kernel_major, rep->kernel_minor);
    printf("HW: PACA=%d BTI=%d MTE=%d GPU/WV=%d | SELinux=%s\n",
           rep->has_paca, rep->has_bti, rep->has_mte, rep->has_gpu_or_webview, rep->selinux_ctx);
    printf("Kernel=%s\n", rep->uname_release);
    printf("\n[Domain Summaries]\n");
    printf("  KSU/VFS/ABI : [%s] %s\n", vstr(rep->ksu_verdict), rep->ksu_summary);
    printf("  Zygisk/ELF  : [%s] %s\n", vstr(rep->zygisk_verdict), rep->zygisk_summary);
    printf("  OVERALL     : [%s] %s\n", vstr(rep->overall_verdict), rep->overall_summary);

    printf("\n[Findings (%d)]\n", rep->finding_count);
    for (int i = 0; i < rep->finding_count; i++) {
        const hb_finding_t *f = &rep->findings[i];
        printf("  [P%d][%-4s][T%d][%-11s][%-10s] %-22s (+%2d, %4lluus): %s\n",
               f->phase, f->code[0] ? f->code : "-", f->tier, vstr(f->verdict),
               f->domain, f->id, f->score, (unsigned long long)f->duration_us, f->summary);
        if (f->evidence[0]) {
            printf("      evidence [%s]: %s\n", isostr(f->iso_mode), f->evidence);
        }
        if (show_raw && f->raw_len > 0 && rep->raw_arena) {
            printf("      raw: %.*s\n", (int)f->raw_len, rep->raw_arena + f->raw_off);
        }
    }
    printf("====================================================================================================\n");
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [options]\n"
        "  --list-probes      Print JSON catalog of all native probes\n"
        "  --probe <csv>      Run only specific probes (e.g. B1,C1,D5 or ksu_erofs_statx)\n"
        "  --phase <0..5>     Run only probes in a specific phase\n"
        "  --raw              Include structured rawEvidence JSON for each probe\n"
        "  --no-pollute       Skip irreversible in-process mutations\n"
        "  --json             Output full JSON report\n"
        "  --out <path>       Write output to file instead of stdout\n"
        "  --drop-uid <uid>   Drop root to given UID before scanning\n",
        prog);
}

int main(int argc, char **argv) {
    int json = 0, list_probes = 0, show_raw = 0;
    int drop_uid = -1;
    const char *probe_csv = NULL;
    const char *out_path = NULL;
    hb_scan_options_t opts;
    memset(&opts, 0, sizeof(opts));

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) json = 1;
        else if (strcmp(argv[i], "--list-probes") == 0) list_probes = 1;
        else if (strcmp(argv[i], "--raw") == 0) {
            show_raw = 1;
            opts.flags |= HB_OPT_RAW_EVIDENCE;
        } else if (strcmp(argv[i], "--no-pollute") == 0) {
            opts.flags |= HB_OPT_NO_POLLUTE;
        } else if (strcmp(argv[i], "--probe") == 0 && i + 1 < argc) {
            probe_csv = argv[++i];
        } else if (strcmp(argv[i], "--phase") == 0 && i + 1 < argc) {
            int ph = atoi(argv[++i]);
            if (ph >= 0 && ph <= 5) opts.phase_mask |= (1u << ph);
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--drop-uid") == 0 && i + 1 < argc) {
            drop_uid = atoi(argv[++i]);
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
    }

    if (list_probes) {
        char *cat = hb_list_probes_json_alloc();
        if (cat) {
            fputs(cat, stdout);
            free(cat);
        }
        return 0;
    }

    if (probe_csv) {
        if (hb_parse_probe_csv(probe_csv, &opts.probe_mask) != 0) {
            fprintf(stderr, "Invalid probe spec: %s\n", probe_csv);
            return 2;
        }
    }

    if (drop_uid > 0 && getuid() == 0) {
        if (setgid((gid_t)drop_uid) != 0 || setuid((uid_t)drop_uid) != 0) {
            fprintf(stderr, "drop uid failed: %s\n", strerror(errno));
            return 1;
        }
    }

    hb_native_report_t *rep = (hb_native_report_t *)calloc(1, sizeof(hb_native_report_t));
    if (!rep) return 1;
    hb_run_native_scan_ex(&opts, rep);

    if (json) {
        char *buf = hb_native_report_to_json_alloc(rep);
        if (buf) {
            if (out_path) {
                FILE *f = fopen(out_path, "w");
                if (f) { fputs(buf, f); fclose(f); }
                else fprintf(stderr, "open %s failed: %s\n", out_path, strerror(errno));
            } else {
                fputs(buf, stdout);
            }
            free(buf);
        }
    } else {
        print_report(rep, show_raw);
    }

    hb_report_free(rep);
    free(rep);
    return 0;
}
