#define _GNU_SOURCE
#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <time.h>
#include <unistd.h>
#include "hb_probe.h"
#include "hb_syscall_arm64.h"

static jstring run_scan_internal(JNIEnv *env, const hb_scan_options_t *opts) {
    hb_native_report_t *rep = (hb_native_report_t *)calloc(1, sizeof(hb_native_report_t));
    if (!rep) {
        return (*env)->NewStringUTF(env, "{\"error\":\"out of memory\"}");
    }

    hb_run_native_scan_ex(opts, rep);
    char *json = hb_native_report_to_json_alloc(rep);
    jstring result = (*env)->NewStringUTF(env, json ? json : "{\"error\":\"json alloc failed\"}");

    free(json);
    hb_report_free(rep);
    free(rep);
    return result;
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_ProbeBridge_nativeRunHoneyBadger(JNIEnv *env, jobject thiz) {
    (void)thiz;
    hb_scan_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.flags = HB_OPT_RAW_EVIDENCE;
    opts.worker_tid = (int)syscall(SYS_gettid);
    return run_scan_internal(env, &opts);
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_ProbeBridge_nativeRunScanEx(
    JNIEnv *env, jobject thiz,
    jstring jProbeCsv, jint phaseMask, jint flags
) {
    (void)thiz;
    hb_scan_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.phase_mask = (uint32_t)phaseMask;
    opts.flags = (uint32_t)flags;
    opts.worker_tid = (int)syscall(SYS_gettid);

    if (jProbeCsv != NULL) {
        const char *csv = (*env)->GetStringUTFChars(env, jProbeCsv, NULL);
        if (csv) {
            if (csv[0] != '\0') {
                if (hb_parse_probe_csv(csv, &opts.probe_mask) != 0) {
                    (*env)->ReleaseStringUTFChars(env, jProbeCsv, csv);
                    return (*env)->NewStringUTF(env, "{\"error\":\"invalid probe csv\"}");
                }
            }
            (*env)->ReleaseStringUTFChars(env, jProbeCsv, csv);
        }
    }
    return run_scan_internal(env, &opts);
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_ProbeBridge_nativeListProbes(JNIEnv *env, jobject thiz) {
    (void)thiz;
    char *cat = hb_list_probes_json_alloc();
    jstring res = (*env)->NewStringUTF(env, cat ? cat : "[]");
    free(cat);
    return res;
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_ProbeBridge_nativeRunProbeB2(
    JNIEnv *env, jobject thiz, jstring jLibA, jstring jLibB
) {
    (void)thiz;
    const char *la = jLibA ? (*env)->GetStringUTFChars(env, jLibA, NULL) : NULL;
    const char *lb = jLibB ? (*env)->GetStringUTFChars(env, jLibB, NULL) : NULL;
    char *json = hb_run_b2_probe_json_alloc(la, lb);
    if (la) (*env)->ReleaseStringUTFChars(env, jLibA, la);
    if (lb) (*env)->ReleaseStringUTFChars(env, jLibB, lb);
    jstring res = (*env)->NewStringUTF(env, json ? json : "{}");
    free(json);
    return res;
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_ProbeBridge_nativeRunAppZygoteProbe(JNIEnv *env, jobject thiz) {
    (void)thiz;
    char *json = hb_run_appzygote_probe_json_alloc();
    jstring res = (*env)->NewStringUTF(env, json ? json : "{}");
    free(json);
    return res;
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_ProbeBridge_nativeRunIsolatedViewProbe(JNIEnv *env, jobject thiz) {
    (void)thiz;
    char *json = hb_run_isolated_view_json_alloc();
    jstring res = (*env)->NewStringUTF(env, json ? json : "{}");
    free(json);
    return res;
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_ProbeBridge_nativeRunMainRoScopeFp(JNIEnv *env, jobject thiz) {
    (void)thiz;
    char *json = hb_run_main_ro_scope_fp_json_alloc();
    jstring res = (*env)->NewStringUTF(env, json ? json : "{}");
    free(json);
    return res;
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_ProbeBridge_nativeRunKeystoreBinderProbe(JNIEnv *env, jobject thiz) {
    (void)thiz;
    char *json = hb_run_keystore_binder_json_alloc();
    jstring res = (*env)->NewStringUTF(env, json ? json : "{}");
    free(json);
    return res;
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_ProbeBridge_nativeRunOmkBinderOracle(JNIEnv *env, jobject thiz, jboolean jRunQtiSlots) {
    (void)thiz;
    char *json = hb_run_omk_binder_oracle_json_alloc(jRunQtiSlots == JNI_TRUE ? 1 : 0);
    jstring res = (*env)->NewStringUTF(env, json ? json : "{}");
    free(json);
    return res;
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_ProbeBridge_nativeGetKeystoreKeyChars(JNIEnv *env, jobject thiz, jstring jAlias) {
    (void)thiz;
    if (!jAlias) return (*env)->NewStringUTF(env, "{\"avail\":false}");
    const char *alias = (*env)->GetStringUTFChars(env, jAlias, NULL);
    if (!alias) return (*env)->NewStringUTF(env, "{\"avail\":false}");
    char *json = hb_run_keystore_key_chars_json_alloc(alias);
    (*env)->ReleaseStringUTFChars(env, jAlias, alias);
    jstring res = (*env)->NewStringUTF(env, json ? json : "{\"avail\":false}");
    free(json);
    return res;
}

JNIEXPORT jint JNICALL
Java_com_scdetector_app_ProbeBridge_nativeGetPriorityUser(JNIEnv *env, jobject thiz, jint uid) {
    (void)env; (void)thiz;
    long r = hb_raw_syscall6(__NR_getpriority, PRIO_USER, (long)uid, 0, 0, 0, 0);
    return (jint)r;
}

typedef struct {
    char buf[512];
    int ok;
} jni_prop_buf_t;

static void jni_prop_cb(void *cookie, const char *name, const char *value, uint32_t serial) {
    (void)name; (void)serial;
    jni_prop_buf_t *pb = (jni_prop_buf_t *)cookie;
    if (!value) {
        pb->buf[0] = '\0';
        pb->ok = 1;
        return;
    }
    /* Copy strictly valid ASCII / printable bytes (replace non-ASCII bytes with '?' to keep Modified UTF-8 safe) */
    size_t j = 0;
    for (size_t i = 0; value[i] != '\0' && j + 1 < sizeof(pb->buf); i++) {
        unsigned char c = (unsigned char)value[i];
        if (c < 0x80u) {
            pb->buf[j++] = (char)c;
        } else {
            pb->buf[j++] = '?';
        }
    }
    pb->buf[j] = '\0';
    pb->ok = 1;
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_ProbeBridge_nativeGetSystemProperty(JNIEnv *env, jobject thiz, jstring jKey) {
    (void)thiz;
    if (!jKey) return (*env)->NewStringUTF(env, "");
    const char *key = (*env)->GetStringUTFChars(env, jKey, NULL);
    if (!key) return (*env)->NewStringUTF(env, "");
    const prop_info *pi = __system_property_find(key);
    (*env)->ReleaseStringUTFChars(env, jKey, key);
    if (!pi) return (*env)->NewStringUTF(env, "");
    jni_prop_buf_t pb;
    pb.buf[0] = '\0';
    pb.ok = 0;
    __system_property_read_callback(pi, jni_prop_cb, &pb);
    return (*env)->NewStringUTF(env, pb.buf);
}

typedef struct {
    char *json;
    size_t len;
    size_t cap;
    int count;
} jni_soter_svc_ctx_t;

static void jni_json_clean_ascii(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return;
    size_t j = 0;
    if (src) {
        for (size_t i = 0; src[i] != '\0' && j + 1 < cap; i++) {
            unsigned char c = (unsigned char)src[i];
            if (c >= 0x20u && c < 0x7fu && c != '"' && c != '\\') {
                dst[j++] = (char)c;
            }
        }
    }
    dst[j] = '\0';
}

static void jni_soter_svc_read_cb(void *cookie, const char *name, const char *value, uint32_t serial) {
    jni_soter_svc_ctx_t *ctx = (jni_soter_svc_ctx_t *)cookie;
    if (!ctx || !name) return;
    if (strncmp(name, "init.svc.", 9) != 0) return;
    if (!strcasestr(name + 9, "soter")) return;

    char cname[160], cval[96];
    jni_json_clean_ascii(name, cname, sizeof(cname));
    jni_json_clean_ascii(value ? value : "", cval, sizeof(cval));
    uint32_t upd_cnt = (serial >> 1) & 0x7fffU;

    char item[360];
    int n = snprintf(item, sizeof(item),
                     "%s{\"name\":\"%s\",\"val\":\"%s\",\"serial\":%u,\"updCnt\":%u}",
                     ctx->count > 0 ? "," : "", cname, cval, serial, upd_cnt);
    if (n <= 0 || (size_t)n >= sizeof(item)) return;
    if (ctx->len + (size_t)n + 16 >= ctx->cap) return;
    memcpy(ctx->json + ctx->len, item, (size_t)n);
    ctx->len += (size_t)n;
    ctx->json[ctx->len] = '\0';
    ctx->count++;
}

static void jni_soter_svc_foreach_cb(const prop_info *pi, void *cookie) {
    if (!pi) return;
    __system_property_read_callback(pi, jni_soter_svc_read_cb, cookie);
}

JNIEXPORT jstring JNICALL
Java_com_scdetector_app_ProbeBridge_nativeGetSoterServiceProps(JNIEnv *env, jobject thiz) {
    (void)thiz;
    char buf[4096];
    struct timespec bt = {0, 0};
    clock_gettime(CLOCK_BOOTTIME, &bt);
    int head = snprintf(buf, sizeof(buf), "{\"uptimeSec\":%lld,\"services\":[", (long long)bt.tv_sec);
    if (head < 0) return (*env)->NewStringUTF(env, "{\"uptimeSec\":0,\"services\":[]}");

    jni_soter_svc_ctx_t ctx;
    ctx.json = buf;
    ctx.len = (size_t)head;
    ctx.cap = sizeof(buf) - 4;
    ctx.count = 0;
    __system_property_foreach(jni_soter_svc_foreach_cb, &ctx);
    snprintf(buf + ctx.len, sizeof(buf) - ctx.len, "]}");
    return (*env)->NewStringUTF(env, buf);
}
