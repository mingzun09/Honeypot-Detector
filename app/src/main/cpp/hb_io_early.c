#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "hb_syscall_arm64.h"

#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif

typedef struct {
    int ok;
    int err;
    long raw_bytes;
    int64_t rchar;
    int64_t wchar;
    int64_t syscr;
    int64_t syscw;
    int64_t read_bytes;
    int64_t write_bytes;
    int64_t cancelled_write_bytes;
} io_acct_t;

typedef struct __attribute__((packed)) {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[1];
} early_dirent64_t;

static int parse_io_buf(const char *buf, io_acct_t *out) {
    int found = 0;
    const char *p = buf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[96];
        if (len >= sizeof(line)) len = sizeof(line) - 1;
        memcpy(line, p, len);
        line[len] = '\0';

        long long v = 0;
        if (sscanf(line, "rchar: %lld", &v) == 1) { out->rchar = v; found++; }
        else if (sscanf(line, "wchar: %lld", &v) == 1) { out->wchar = v; found++; }
        else if (sscanf(line, "syscr: %lld", &v) == 1) { out->syscr = v; found++; }
        else if (sscanf(line, "syscw: %lld", &v) == 1) { out->syscw = v; found++; }
        else if (sscanf(line, "read_bytes: %lld", &v) == 1) { out->read_bytes = v; found++; }
        else if (sscanf(line, "write_bytes: %lld", &v) == 1) { out->write_bytes = v; found++; }
        else if (sscanf(line, "cancelled_write_bytes: %lld", &v) == 1) { out->cancelled_write_bytes = v; found++; }

        if (!nl) break;
        p = nl + 1;
    }
    return (found >= 4) ? 0 : -1;
}

static int raw_read_io_file(const char *path, io_acct_t *out) {
    memset(out, 0, sizeof(*out));
    long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)path,
                              O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) {
        out->err = (int)(-fd);
        return -1;
    }
    char buf[512];
    long nr = hb_raw_syscall6(__NR_read, fd, (long)(uintptr_t)buf, sizeof(buf) - 1, 0, 0, 0);
    hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
    if (nr <= 0) {
        out->err = (nr < 0) ? (int)(-nr) : EIO;
        return -1;
    }
    buf[nr] = '\0';
    out->raw_bytes = nr;
    if (parse_io_buf(buf, out) == 0) {
        out->ok = 1;
        return 0;
    }
    out->err = EINVAL;
    return -1;
}

static int raw_read_small(const char *path, char *buf, size_t cap) {
    if (!buf || cap < 2) return -1;
    buf[0] = '\0';
    long fd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)path,
                              O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return -1;
    long nr = hb_raw_syscall6(__NR_read, fd, (long)(uintptr_t)buf, (long)(cap - 1), 0, 0, 0);
    hb_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
    if (nr < 0) return -1;
    buf[nr] = '\0';
    return (int)nr;
}

static char g_early_json[2048];
static int  g_early_captured = 0;

/*
 * Executed IMMEDIATELY when System.loadLibrary("hb_io_early") runs inside
 * HbAppComponentFactory.instantiateClassLoader() — before ContentProvider,
 * Application.onCreate(), Resources, or Service.onCreate()!
 * Uses strictly ARM64 raw svc #0 and stack buffers (zero malloc / zero stdio).
 */
__attribute__((constructor))
static void hb_io_early_ctor(void) {
    int pid = (int)getpid();
    int tid = (int)syscall(SYS_gettid);
    int uid = (int)getuid();

    /* Release APKs run with PR_SET_DUMPABLE=0, which causes Linux task_dump_owner()
     * to mark /proc/self/io & /proc/self/task/<tid>/io as root:root 0400 (-EACCES).
     * Temporarily toggle PR_SET_DUMPABLE=1 (zero syscr/syscw impact!) and restore right after. */
    int prev_dumpable = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
    if (prev_dumpable == 0) {
        (void)prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    }

    char main_io_path[64], cur_io_path[64];
    snprintf(main_io_path, sizeof(main_io_path), "/proc/self/task/%d/io", pid);
    snprintf(cur_io_path, sizeof(cur_io_path), "/proc/self/task/%d/io", tid);

    /* 1. Capture pure main-thread ioac FIRST before any of our own /proc reads */
    io_acct_t main_init;
    raw_read_io_file(main_io_path, &main_init);

    /* 2. Exact dead-thread ghost I/O conservation law (Scheme B: signal->ioac)
     * Read all OTHER live threads first, then read self_before immediately before /proc/self/io.
     * Because fs/read_write.c increments syscr/rchar AFTER vfs_read returns,
     * whole == signal->ioac + other_sum + (self_before + {syscr:1, rchar:n_self_before})! */
    io_acct_t other_sum;
    memset(&other_sum, 0, sizeof(other_sum));
    int live_threads = 0;
    int other_read_ok = 0, other_read_fail = 0;

    long tdfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)"/proc/self/task",
                                O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
    if (tdfd >= 0) {
        char dbuf[4096];
        for (;;) {
            long nr = hb_raw_syscall6(__NR_getdents64, tdfd, (long)(uintptr_t)dbuf, sizeof(dbuf), 0, 0, 0);
            if (nr <= 0) break;
            for (long pos = 0; pos < nr; ) {
                const early_dirent64_t *de = (const early_dirent64_t *)(dbuf + pos);
                if (de->d_reclen == 0 || pos + de->d_reclen > nr) break;
                pos += de->d_reclen;
                if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
                int t = atoi(de->d_name);
                if (t <= 0) continue;
                live_threads++;
                if (t == tid) continue;
                char tp[64];
                snprintf(tp, sizeof(tp), "/proc/self/task/%d/io", t);
                io_acct_t ti;
                if (raw_read_io_file(tp, &ti) == 0) {
                    other_read_ok++;
                    other_sum.rchar += ti.rchar;
                    other_sum.wchar += ti.wchar;
                    other_sum.syscr += ti.syscr;
                    other_sum.syscw += ti.syscw;
                    other_sum.read_bytes += ti.read_bytes;
                    other_sum.write_bytes += ti.write_bytes;
                    other_sum.cancelled_write_bytes += ti.cancelled_write_bytes;
                } else {
                    other_read_fail++;
                }
            }
        }
        hb_raw_syscall6(__NR_close, tdfd, 0, 0, 0, 0, 0);
    }

    io_acct_t self_before, whole;
    int sb_ok = (raw_read_io_file(cur_io_path, &self_before) == 0);
    int wh_ok = (raw_read_io_file("/proc/self/io", &whole) == 0);

    if (prev_dumpable == 0) {
        (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    int ghost_valid = (sb_ok && wh_ok && other_read_fail == 0) ? 1 : 0;
    int64_t ghost_syscr = 0, ghost_syscw = 0, ghost_rchar = 0, ghost_wchar = 0;
    int64_t ghost_rbytes = 0, ghost_wbytes = 0;
    if (ghost_valid) {
        ghost_syscr  = whole.syscr - other_sum.syscr - (self_before.syscr + 1);
        ghost_rchar  = whole.rchar - other_sum.rchar - (self_before.rchar + self_before.raw_bytes);
        ghost_syscw  = whole.syscw - other_sum.syscw - self_before.syscw;
        ghost_wchar  = whole.wchar - other_sum.wchar - self_before.wchar;
        ghost_rbytes = whole.read_bytes - other_sum.read_bytes - self_before.read_bytes;
        ghost_wbytes = whole.write_bytes - other_sum.write_bytes - self_before.write_bytes;
    }

    /* 3. Scheme D auxiliary unerasable kernel counters (read AFTER io snapshot is frozen!) */
    long ppid = -1, threads_status = -1, seccomp = -1;
    long long vol_ctx = -1, nonvol_ctx = -1;
    char st_path[64], st_buf[2048];
    snprintf(st_path, sizeof(st_path), "/proc/self/task/%d/status", pid);
    if (raw_read_small(st_path, st_buf, sizeof(st_buf)) > 0) {
        char *line = st_buf;
        while (line && *line) {
            char *nl = strchr(line, '\n');
            if (nl) *nl = '\0';
            if (strncmp(line, "PPid:", 5) == 0) ppid = atol(line + 5);
            else if (strncmp(line, "Threads:", 8) == 0) threads_status = atol(line + 8);
            else if (strncmp(line, "Seccomp:", 8) == 0) seccomp = atol(line + 8);
            else if (strncmp(line, "voluntary_ctxt_switches:", 24) == 0) vol_ctx = atoll(line + 24);
            else if (strncmp(line, "nonvoluntary_ctxt_switches:", 27) == 0) nonvol_ctx = atoll(line + 27);
            line = nl ? (nl + 1) : NULL;
        }
    }

    unsigned long long minflt = 0, cminflt = 0, majflt = 0, cmajflt = 0, starttime = 0;
    char stat_buf[1024];
    if (raw_read_small("/proc/self/stat", stat_buf, sizeof(stat_buf)) > 0) {
        char *rp = strrchr(stat_buf, ')');
        if (rp && rp[1] == ' ') {
            /* Fields after ") ": state(3), ppid(4), pgrp(5), session(6), tty(7), tpgid(8), flags(9),
             * minflt(10), cminflt(11), majflt(12), cmajflt(13), utime(14)..delayacct(21), starttime(22) */
            char state = 0;
            long d4, d5, d6, d7, d8;
            unsigned long d9, u14, u15;
            long d16, d17, d18, d19, d20, d21;
            (void)sscanf(rp + 2,
                         "%c %ld %ld %ld %ld %ld %lu %llu %llu %llu %llu %lu %lu %ld %ld %ld %ld %ld %ld %llu",
                         &state, &d4, &d5, &d6, &d7, &d8, &d9,
                         &minflt, &cminflt, &majflt, &cmajflt,
                         &u14, &u15, &d16, &d17, &d18, &d19, &d20, &d21, &starttime);
        }
    }

    int open_fds = 0, max_fd = -1;
    long fdfd = hb_raw_syscall6(__NR_openat, AT_FDCWD, (long)(uintptr_t)"/proc/self/fd",
                                O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
    if (fdfd >= 0) {
        char dbuf[4096];
        for (;;) {
            long nr = hb_raw_syscall6(__NR_getdents64, fdfd, (long)(uintptr_t)dbuf, sizeof(dbuf), 0, 0, 0);
            if (nr <= 0) break;
            for (long pos = 0; pos < nr; ) {
                const early_dirent64_t *de = (const early_dirent64_t *)(dbuf + pos);
                if (de->d_reclen == 0 || pos + de->d_reclen > nr) break;
                pos += de->d_reclen;
                if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
                int n = atoi(de->d_name);
                if (n == (int)fdfd) continue;
                open_fds++;
                if (n > max_fd) max_fd = n;
            }
        }
        hb_raw_syscall6(__NR_close, fdfd, 0, 0, 0, 0, 0);
    }
    int fd_holes = (max_fd >= 0 && max_fd + 1 >= open_fds) ? (max_fd + 1 - open_fds) : 0;

    char se_ctx[128] = "";
    int cl = raw_read_small("/proc/self/attr/current", se_ctx, sizeof(se_ctx));
    while (cl > 0 && (se_ctx[cl - 1] == '\n' || se_ctx[cl - 1] == '\0')) se_ctx[--cl] = '\0';

    char cmd_buf[160] = "";
    int cmd_len = 0;
    if (raw_read_small("/proc/self/cmdline", cmd_buf, sizeof(cmd_buf)) > 0) {
        cmd_len = (int)strlen(cmd_buf);
    }

    int64_t ipc_rchar = main_init.rchar - main_init.read_bytes;
    int64_t ipc_wchar = main_init.wchar - main_init.write_bytes;

    snprintf(g_early_json, sizeof(g_early_json),
        "{"
        "\"pid\":%d,\"tid\":%d,\"uid\":%d,\"ppid\":%ld,\"seccomp\":%ld,\"procNameLen\":%d,\"ctx\":\"%s\","
        "\"mainOk\":%s,\"mainErr\":%d,"
        "\"main\":{\"syscr\":%lld,\"syscw\":%lld,\"rchar\":%lld,\"wchar\":%lld,"
        "\"readBytes\":%lld,\"writeBytes\":%lld,\"ipcRchar\":%lld,\"ipcWchar\":%lld},"
        "\"whole\":{\"ok\":%s,\"syscr\":%lld,\"syscw\":%lld,\"rchar\":%lld,\"wchar\":%lld},"
        "\"otherSum\":{\"count\":%d,\"fail\":%d,\"syscr\":%lld,\"syscw\":%lld,\"rchar\":%lld,\"wchar\":%lld},"
        "\"ghost\":{\"valid\":%s,\"syscr\":%lld,\"syscw\":%lld,\"rchar\":%lld,\"wchar\":%lld,"
        "\"readBytes\":%lld,\"writeBytes\":%lld},"
        "\"aux\":{\"liveThreads\":%d,\"statusThreads\":%ld,\"volCtx\":%lld,\"nonvolCtx\":%lld,"
        "\"minflt\":%llu,\"majflt\":%llu,\"openFds\":%d,\"maxFd\":%d,\"fdHoles\":%d,\"startTick\":%llu}"
        "}",
        pid, tid, uid, ppid, seccomp, cmd_len, se_ctx,
        main_init.ok ? "true" : "false", main_init.err,
        (long long)main_init.syscr, (long long)main_init.syscw,
        (long long)main_init.rchar, (long long)main_init.wchar,
        (long long)main_init.read_bytes, (long long)main_init.write_bytes,
        (long long)ipc_rchar, (long long)ipc_wchar,
        wh_ok ? "true" : "false", (long long)whole.syscr, (long long)whole.syscw,
        (long long)whole.rchar, (long long)whole.wchar,
        other_read_ok, other_read_fail,
        (long long)other_sum.syscr, (long long)other_sum.syscw,
        (long long)other_sum.rchar, (long long)other_sum.wchar,
        ghost_valid ? "true" : "false",
        (long long)ghost_syscr, (long long)ghost_syscw,
        (long long)ghost_rchar, (long long)ghost_wchar,
        (long long)ghost_rbytes, (long long)ghost_wbytes,
        live_threads, threads_status, vol_ctx, nonvol_ctx,
        minflt, majflt, open_fds, max_fd, fd_holes, starttime);
    g_early_captured = 1;
}

/* ============================================================================
 * Scheme C: In-Process Pure-ioctl Binder Channel Zero-Delta Self-Calibration
 * Linux binder_ioctl() NEVER calls vfs_read()/vfs_write(), so wrapping a warmed
 * AIBinder_transact(IKeystoreService.getInterfaceVersion) with raw reads of
 * /proc/self/task/<cur_tid>/io MUST show extra_syscr == 0, extra_syscw == 0,
 * extra_wchar == 0 across ALL stock OEMs (0% OEM startup baseline coupling!).
 * ============================================================================ */
typedef struct AIBinder AIBinder;
typedef struct AIBinder_Class AIBinder_Class;
typedef struct AParcel AParcel;
typedef int32_t binder_status_t;
typedef int32_t transaction_code_t;
typedef uint32_t binder_flags_t;

typedef AIBinder *(*fn_check_svc_t)(const char *);
typedef void (*fn_dec_strong_t)(AIBinder *);
typedef AIBinder_Class *(*fn_cls_def_t)(const char *, void *(*)(void *), void (*)(void *),
                                        binder_status_t (*)(AIBinder *, transaction_code_t, const AParcel *, AParcel *));
typedef int (*fn_assoc_t)(AIBinder *, const AIBinder_Class *);
typedef binder_status_t (*fn_prep_tx_t)(AIBinder *, AParcel **);
typedef binder_status_t (*fn_transact_t)(AIBinder *, transaction_code_t, AParcel **, AParcel **, binder_flags_t);
typedef void (*fn_parcel_del_t)(AParcel *);
typedef binder_status_t (*fn_read_i32_t)(const AParcel *, int32_t *);

static void *early_dummy_on_create(void *a) { return a; }
static void early_dummy_on_destroy(void *u) { (void)u; }
static binder_status_t early_dummy_on_tx(AIBinder *b, transaction_code_t c, const AParcel *in, AParcel *out) {
    (void)b; (void)c; (void)in; (void)out; return -38;
}

static AIBinder_Class *g_ks_cls = NULL;

static int run_single_ks_ver_tx(
    AIBinder *svc,
    fn_prep_tx_t p_prep,
    fn_transact_t p_tx,
    fn_parcel_del_t p_del,
    fn_read_i32_t p_ri32,
    int32_t *out_ver
) {
    AParcel *in = NULL, *out = NULL;
    binder_status_t st = p_prep(svc, &in);
    if (st != 0 || !in) return (int)st;
    st = p_tx(svc, 0x00ffffff, &in, &out, 0); /* INTERFACE_TRANSACTION getInterfaceVersion */
    if (st == 0 && out) {
        int32_t exc = 0, ver = -1;
        (void)p_ri32(out, &exc);
        if (exc == 0 && p_ri32(out, &ver) == 0 && out_ver) *out_ver = ver;
    }
    if (out) p_del(out);
    return (int)st;
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_EarlyIoBridge_nativeGetEarlyIoJson(JNIEnv *env, jobject thiz) {
    (void)thiz;
    return (*env)->NewStringUTF(env, g_early_captured ? g_early_json : "{}");
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_EarlyIoBridge_nativeRunBinderIoctlSelfCheck(JNIEnv *env, jobject thiz) {
    (void)thiz;
    char out[768];
    int tid = (int)syscall(SYS_gettid);
    char io_path[64];
    snprintf(io_path, sizeof(io_path), "/proc/self/task/%d/io", tid);

    void *lib = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        snprintf(out, sizeof(out), "{\"avail\":false,\"err\":\"dlopen libbinder_ndk failed\"}");
        return (*env)->NewStringUTF(env, out);
    }
    fn_check_svc_t p_chk = (fn_check_svc_t)dlsym(lib, "AServiceManager_checkService");
    fn_dec_strong_t p_dec = (fn_dec_strong_t)dlsym(lib, "AIBinder_decStrong");
    fn_cls_def_t p_def = (fn_cls_def_t)dlsym(lib, "AIBinder_Class_define");
    fn_assoc_t p_assoc = (fn_assoc_t)dlsym(lib, "AIBinder_associateClass");
    fn_prep_tx_t p_prep = (fn_prep_tx_t)dlsym(lib, "AIBinder_prepareTransaction");
    fn_transact_t p_tx = (fn_transact_t)dlsym(lib, "AIBinder_transact");
    fn_parcel_del_t p_del = (fn_parcel_del_t)dlsym(lib, "AParcel_delete");
    fn_read_i32_t p_ri32 = (fn_read_i32_t)dlsym(lib, "AParcel_readInt32");
    if (!p_chk || !p_dec || !p_def || !p_assoc || !p_prep || !p_tx || !p_del || !p_ri32) {
        snprintf(out, sizeof(out), "{\"avail\":false,\"err\":\"dlsym missing\"}");
        return (*env)->NewStringUTF(env, out);
    }
    if (!g_ks_cls) {
        g_ks_cls = p_def("android.system.keystore2.IKeystoreService",
                         early_dummy_on_create, early_dummy_on_destroy, early_dummy_on_tx);
    }
    AIBinder *svc = p_chk("android.system.keystore2.IKeystoreService/default");
    if (!svc || !g_ks_cls || !p_assoc(svc, g_ks_cls)) {
        if (svc) p_dec(svc);
        snprintf(out, sizeof(out), "{\"avail\":false,\"err\":\"keystore2 service unavailable\"}");
        return (*env)->NewStringUTF(env, out);
    }

    /* Warm up 1 transaction so binder mmap & service proxy are settled */
    int32_t ver = -1;
    int warm_st = run_single_ks_ver_tx(svc, p_prep, p_tx, p_del, p_ri32, &ver);

    int prev_dumpable = prctl(PR_GET_DUMPABLE, 0, 0, 0, 0);
    if (prev_dumpable == 0) {
        (void)prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    }

    /* Self-calibration: 2 consecutive reads of /proc/self/task/<tid>/io with NO binder tx */
    io_acct_t c0, c1;
    memset(&c0, 0, sizeof(c0));
    memset(&c1, 0, sizeof(c1));
    int r0_ok = (raw_read_io_file(io_path, &c0) == 0);
    int r1_ok = r0_ok && (raw_read_io_file(io_path, &c1) == 0);
    int cal_ok = (r0_ok && r1_ok);
    int64_t cal_syscr = cal_ok ? (c1.syscr - c0.syscr) : 0;
    int64_t cal_syscw = cal_ok ? (c1.syscw - c0.syscw) : 0;
    int64_t cal_rchar = cal_ok ? (c1.rchar - c0.rchar) : 0;
    int64_t cal_wchar = cal_ok ? (c1.wchar - c0.wchar) : 0;

    /* 2 consecutive trials wrapping AIBinder_transact(getInterfaceVersion) */
    int tx_st[2] = { -1, -1 };
    int64_t ex_syscr[2] = { 0, 0 }, ex_syscw[2] = { 0, 0 };
    int64_t ex_rchar[2] = { 0, 0 }, ex_wchar[2] = { 0, 0 };
    if (cal_ok) {
        for (int t = 0; t < 2; t++) {
            io_acct_t a, b;
            memset(&a, 0, sizeof(a));
            memset(&b, 0, sizeof(b));
            if (raw_read_io_file(io_path, &a) == 0) {
                tx_st[t] = run_single_ks_ver_tx(svc, p_prep, p_tx, p_del, p_ri32, &ver);
                if (raw_read_io_file(io_path, &b) == 0) {
                    ex_syscr[t] = (b.syscr - a.syscr) - cal_syscr;
                    ex_syscw[t] = (b.syscw - a.syscw) - cal_syscw;
                    ex_rchar[t] = (b.rchar - a.rchar) - cal_rchar;
                    ex_wchar[t] = (b.wchar - a.wchar) - cal_wchar;
                }
            }
        }
    }
    if (prev_dumpable == 0) {
        (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    p_dec(svc);

    snprintf(out, sizeof(out),
        "{\"avail\":%s,\"warmSt\":%d,\"ifaceVer\":%d,"
        "\"cal\":{\"syscr\":%lld,\"syscw\":%lld,\"rchar\":%lld,\"wchar\":%lld},"
        "\"t1\":{\"txSt\":%d,\"extraSyscr\":%lld,\"extraSyscw\":%lld,\"extraRchar\":%lld,\"extraWchar\":%lld},"
        "\"t2\":{\"txSt\":%d,\"extraSyscr\":%lld,\"extraSyscw\":%lld,\"extraRchar\":%lld,\"extraWchar\":%lld}}",
        (cal_ok && warm_st == 0) ? "true" : "false", warm_st, (int)ver,
        (long long)cal_syscr, (long long)cal_syscw, (long long)cal_rchar, (long long)cal_wchar,
        tx_st[0], (long long)ex_syscr[0], (long long)ex_syscw[0], (long long)ex_rchar[0], (long long)ex_wchar[0],
        tx_st[1], (long long)ex_syscr[1], (long long)ex_syscw[1], (long long)ex_rchar[1], (long long)ex_wchar[1]);
    return (*env)->NewStringUTF(env, out);
}
