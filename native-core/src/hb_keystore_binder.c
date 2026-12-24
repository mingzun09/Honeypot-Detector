#define _GNU_SOURCE
#include "hb_internal.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * [A4] Native libbinder_ndk IKeystoreService Stable AIDL Metadata + Singleton
 *      + Headless Vulkan Physical GPU VendorID Probe (for A3 PIF cross-check)
 *
 * Uses dynamic dlsym() on libbinder_ndk.so & libvulkan.so so Android 13-18
 * devices with varying NDK/APEX exports never crash at load time.
 * ============================================================================ */

/* Opaque libbinder_ndk types (stable C ABI since Android 10 / API 29) */
typedef struct AIBinder AIBinder;
typedef struct AIBinder_Class AIBinder_Class;
typedef struct AParcel AParcel;
typedef int32_t binder_status_t;
typedef uint32_t transaction_code_t;
typedef uint32_t binder_flags_t;

#define HB_FIRST_CALL_TX             1u
#define HB_TX_GET_SECURITY_LEVEL     (HB_FIRST_CALL_TX + 0u) /* IKeystoreService::getSecurityLevel */
#define HB_TX_GET_INTERFACE_HASH     (HB_FIRST_CALL_TX + 16777213u) /* 0x00fffffe */
#define HB_TX_GET_INTERFACE_VERSION  (HB_FIRST_CALL_TX + 16777214u) /* 0x00ffffff */

typedef void *(*fn_onCreate)(void *args);
typedef void (*fn_onDestroy)(void *userData);
typedef binder_status_t (*fn_onTransact)(AIBinder *binder, transaction_code_t code,
                                         const AParcel *in, AParcel *out);

typedef AIBinder *(*fn_AServiceManager_checkService)(const char *instance);
typedef AIBinder_Class *(*fn_AIBinder_Class_define)(const char *interfaceDescriptor,
                                                    fn_onCreate onCreate,
                                                    fn_onDestroy onDestroy,
                                                    fn_onTransact onTransact);
typedef bool (*fn_AIBinder_associateClass)(AIBinder *binder, const AIBinder_Class *clazz);
typedef binder_status_t (*fn_AIBinder_prepareTransaction)(AIBinder *binder, AParcel **in);
typedef binder_status_t (*fn_AIBinder_transact)(AIBinder *binder, transaction_code_t code,
                                                AParcel **in, AParcel **out, binder_flags_t flags);
typedef void (*fn_AIBinder_decStrong)(AIBinder *binder);
typedef binder_status_t (*fn_AParcel_writeInt32)(AParcel *parcel, int32_t val);
typedef binder_status_t (*fn_AParcel_readInt32)(const AParcel *parcel, int32_t *val);
typedef binder_status_t (*fn_AParcel_readStrongBinder)(const AParcel *parcel, AIBinder **val);
typedef binder_status_t (*fn_AParcel_readString)(const AParcel *parcel, void *stringData,
                                                 bool (*allocator)(void *, int32_t, char **));
typedef void (*fn_AParcel_delete)(AParcel *parcel);

static void *hb_dummy_onCreate(void *args) { return args; }
static void hb_dummy_onDestroy(void *userData) { (void)userData; }
static binder_status_t hb_dummy_onTransact(AIBinder *b, transaction_code_t c,
                                           const AParcel *in, AParcel *out) {
    (void)b; (void)c; (void)in; (void)out;
    return -38; /* STATUS_UNKNOWN_TRANSACTION */
}

typedef struct {
    fn_AServiceManager_checkService checkService;
    fn_AIBinder_Class_define        defineClass;
    fn_AIBinder_associateClass      associateClass;
    fn_AIBinder_prepareTransaction  prepareTx;
    fn_AIBinder_transact            transact;
    fn_AIBinder_decStrong           decStrong;
    fn_AParcel_writeInt32           writeInt32;
    fn_AParcel_readInt32            readInt32;
    fn_AParcel_readStrongBinder     readBinder;
    fn_AParcel_readString           readString;
    fn_AParcel_delete               delParcel;
} binder_api_t;

typedef int32_t (*fn_AParcel_getDataPosition)(const AParcel *);
typedef binder_status_t (*fn_AParcel_setDataPosition)(const AParcel *, int32_t);
typedef int32_t (*fn_AParcel_getDataSize)(const AParcel *);
typedef binder_status_t (*fn_AParcel_writeInt64)(AParcel *, int64_t);
typedef binder_status_t (*fn_AParcel_writeBool)(AParcel *, bool);
typedef binder_status_t (*fn_AParcel_writeString)(AParcel *, const char *, int32_t);
typedef binder_status_t (*fn_AParcel_writeByteArray)(AParcel *, const int8_t *, int32_t);

typedef struct {
    binder_api_t               base;
    fn_AParcel_getDataPosition getPos;
    fn_AParcel_setDataPosition setPos;
    fn_AParcel_getDataSize     getDataSize;
    fn_AParcel_writeInt64      writeInt64;
    fn_AParcel_writeBool       writeBool;
    fn_AParcel_writeString     writeString;
    fn_AParcel_writeByteArray  writeBytes;
} a9_bapi_t;

/* Shared process-lifetime libbinder_ndk & AIBinder_Class registry (never dlclosed after class registration) */
static pthread_once_t s_binder_once = PTHREAD_ONCE_INIT;
static void *s_binder_lib = NULL;
static a9_bapi_t s_bapi;
static int s_bapi_base_ok = 0;
static int s_bapi_a9_ok = 0;
static AIBinder_Class *s_cls_svc = NULL;
static AIBinder_Class *s_cls_sl  = NULL;
static AIBinder_Class *s_cls_op  = NULL;

static void hb_init_binder_once(void) {
    memset(&s_bapi, 0, sizeof(s_bapi));
    s_binder_lib = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (!s_binder_lib) return;

    s_bapi.base.checkService   = (fn_AServiceManager_checkService)dlsym(s_binder_lib, "AServiceManager_checkService");
    s_bapi.base.defineClass    = (fn_AIBinder_Class_define)dlsym(s_binder_lib, "AIBinder_Class_define");
    s_bapi.base.associateClass = (fn_AIBinder_associateClass)dlsym(s_binder_lib, "AIBinder_associateClass");
    s_bapi.base.prepareTx      = (fn_AIBinder_prepareTransaction)dlsym(s_binder_lib, "AIBinder_prepareTransaction");
    s_bapi.base.transact       = (fn_AIBinder_transact)dlsym(s_binder_lib, "AIBinder_transact");
    s_bapi.base.decStrong      = (fn_AIBinder_decStrong)dlsym(s_binder_lib, "AIBinder_decStrong");
    s_bapi.base.writeInt32     = (fn_AParcel_writeInt32)dlsym(s_binder_lib, "AParcel_writeInt32");
    s_bapi.base.readInt32      = (fn_AParcel_readInt32)dlsym(s_binder_lib, "AParcel_readInt32");
    s_bapi.base.readBinder     = (fn_AParcel_readStrongBinder)dlsym(s_binder_lib, "AParcel_readStrongBinder");
    s_bapi.base.readString     = (fn_AParcel_readString)dlsym(s_binder_lib, "AParcel_readString");
    s_bapi.base.delParcel      = (fn_AParcel_delete)dlsym(s_binder_lib, "AParcel_delete");

    s_bapi.getPos              = (fn_AParcel_getDataPosition)dlsym(s_binder_lib, "AParcel_getDataPosition");
    s_bapi.setPos              = (fn_AParcel_setDataPosition)dlsym(s_binder_lib, "AParcel_setDataPosition");
    s_bapi.getDataSize         = (fn_AParcel_getDataSize)dlsym(s_binder_lib, "AParcel_getDataSize");
    s_bapi.writeInt64          = (fn_AParcel_writeInt64)dlsym(s_binder_lib, "AParcel_writeInt64");
    s_bapi.writeBool           = (fn_AParcel_writeBool)dlsym(s_binder_lib, "AParcel_writeBool");
    s_bapi.writeString         = (fn_AParcel_writeString)dlsym(s_binder_lib, "AParcel_writeString");
    s_bapi.writeBytes          = (fn_AParcel_writeByteArray)dlsym(s_binder_lib, "AParcel_writeByteArray");

    if (s_bapi.base.checkService && s_bapi.base.defineClass && s_bapi.base.associateClass &&
        s_bapi.base.prepareTx && s_bapi.base.transact && s_bapi.base.decStrong &&
        s_bapi.base.writeInt32 && s_bapi.base.readInt32 && s_bapi.base.readBinder &&
        s_bapi.base.delParcel) {
        s_cls_svc = s_bapi.base.defineClass("android.system.keystore2.IKeystoreService",
                                            hb_dummy_onCreate, hb_dummy_onDestroy, hb_dummy_onTransact);
        s_cls_sl  = s_bapi.base.defineClass("android.system.keystore2.IKeystoreSecurityLevel",
                                            hb_dummy_onCreate, hb_dummy_onDestroy, hb_dummy_onTransact);
        s_cls_op  = s_bapi.base.defineClass("android.system.keystore2.IKeystoreOperation",
                                            hb_dummy_onCreate, hb_dummy_onDestroy, hb_dummy_onTransact);
        if (s_cls_svc && s_cls_sl) s_bapi_base_ok = 1;
        if (s_bapi_base_ok && s_cls_op && s_bapi.base.readString && s_bapi.getPos &&
            s_bapi.setPos && s_bapi.getDataSize && s_bapi.writeInt64 && s_bapi.writeBool &&
            s_bapi.writeString && s_bapi.writeBytes) {
            s_bapi_a9_ok = 1;
        }
    }
}

typedef struct {
    char buf[128];
} str_alloc_ctx_t;

static bool hb_parcel_str_alloc(void *data, int32_t len, char **out) {
    str_alloc_ctx_t *ctx = (str_alloc_ctx_t *)data;
    if (!ctx) return false;
    if (len < 0) {
        ctx->buf[0] = '\0';
        if (out) *out = NULL;
        return true;
    }
    if (!out || (size_t)len >= sizeof(ctx->buf)) return false;
    *out = ctx->buf;
    return true;
}

static int binder_query_meta(const binder_api_t *api, AIBinder *b,
                             int32_t *out_ver, char *out_hash, size_t hash_cap,
                             int32_t *out_ver_st, int32_t *out_hash_st) {
    *out_ver = -1;
    *out_ver_st = -1;
    *out_hash_st = -1;
    if (out_hash && hash_cap > 0) out_hash[0] = '\0';
    if (!b) return -1;

    /* 1. getInterfaceVersion (0x00ffffff) */
    AParcel *in = NULL, *out = NULL;
    if (api->prepareTx(b, &in) == 0) {
        binder_status_t st = api->transact(b, HB_TX_GET_INTERFACE_VERSION, &in, &out, 0);
        *out_ver_st = st;
        if (st == 0 && out) {
            int32_t exc = -1;
            if (api->readInt32(out, &exc) == 0 && exc == 0) {
                int32_t v = -1;
                if (api->readInt32(out, &v) == 0) *out_ver = v;
            }
        }
        if (out) api->delParcel(out);
    }

    /* 2. getInterfaceHash (0x00fffffe) */
    in = NULL; out = NULL;
    if (api->prepareTx(b, &in) == 0) {
        binder_status_t st = api->transact(b, HB_TX_GET_INTERFACE_HASH, &in, &out, 0);
        *out_hash_st = st;
        if (st == 0 && out) {
            int32_t exc = -1;
            if (api->readInt32(out, &exc) == 0 && exc == 0 && api->readString) {
                str_alloc_ctx_t sctx;
                memset(&sctx, 0, sizeof(sctx));
                if (api->readString(out, &sctx, hb_parcel_str_alloc) == 0 && out_hash) {
                    snprintf(out_hash, hash_cap, "%s", sctx.buf);
                }
            }
        }
        if (out) api->delParcel(out);
    }
    return 0;
}

static AIBinder *binder_get_security_level(const binder_api_t *api, AIBinder *svc,
                                           int32_t sec_level, int32_t *out_tx_st, int32_t *out_exc) {
    *out_tx_st = -1;
    *out_exc = -1;
    if (!svc) return NULL;
    AParcel *in = NULL, *out = NULL;
    AIBinder *sl = NULL;
    if (api->prepareTx(svc, &in) == 0) {
        api->writeInt32(in, sec_level);
        binder_status_t st = api->transact(svc, HB_TX_GET_SECURITY_LEVEL, &in, &out, 0);
        *out_tx_st = st;
        if (st == 0 && out) {
            int32_t exc = -1;
            if (api->readInt32(out, &exc) == 0) {
                *out_exc = exc;
                if (exc == 0) {
                    api->readBinder(out, &sl);
                }
            }
        }
        if (out) api->delParcel(out);
    }
    return sl;
}

/* Minimal Vulkan C ABI definitions for headless physical GPU vendorID query */
typedef void *VkInstance;
typedef void *VkPhysicalDevice;
typedef int32_t VkResult;

typedef struct {
    uint32_t sType;
    const void *pNext;
    const char *pApplicationName;
    uint32_t applicationVersion;
    const char *pEngineName;
    uint32_t engineVersion;
    uint32_t apiVersion;
} hb_VkApplicationInfo;

typedef struct {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    const hb_VkApplicationInfo *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} hb_VkInstanceCreateInfo;

typedef struct {
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t deviceType;
    char     deviceName[256];
    uint8_t  pipelineCacheUUID[16];
    uint8_t  rest[1024]; /* limits + sparseProperties padding */
} hb_VkPhysicalDeviceProperties;

typedef VkResult (*fn_vkCreateInstance)(const hb_VkInstanceCreateInfo *, const void *, VkInstance *);
typedef void (*fn_vkDestroyInstance)(VkInstance, const void *);
typedef VkResult (*fn_vkEnumeratePhysicalDevices)(VkInstance, uint32_t *, VkPhysicalDevice *);
typedef void (*fn_vkGetPhysicalDeviceProperties)(VkPhysicalDevice, hb_VkPhysicalDeviceProperties *);

static void query_vulkan_gpu(uint32_t *out_vendor, uint32_t *out_dev_id,
                             char *out_name, size_t name_cap, int *out_ok) {
    *out_vendor = 0;
    *out_dev_id = 0;
    *out_ok = 0;
    if (out_name && name_cap > 0) out_name[0] = '\0';

    void *vk = dlopen("libvulkan.so", RTLD_LAZY | RTLD_LOCAL);
    if (!vk) return;

    fn_vkCreateInstance pCreate = (fn_vkCreateInstance)dlsym(vk, "vkCreateInstance");
    fn_vkDestroyInstance pDestroy = (fn_vkDestroyInstance)dlsym(vk, "vkDestroyInstance");
    fn_vkEnumeratePhysicalDevices pEnum = (fn_vkEnumeratePhysicalDevices)dlsym(vk, "vkEnumeratePhysicalDevices");
    fn_vkGetPhysicalDeviceProperties pProps = (fn_vkGetPhysicalDeviceProperties)dlsym(vk, "vkGetPhysicalDeviceProperties");

    if (pCreate && pDestroy && pEnum && pProps) {
        hb_VkApplicationInfo app;
        memset(&app, 0, sizeof(app));
        app.sType = 0; /* VK_STRUCTURE_TYPE_APPLICATION_INFO */
        app.pApplicationName = "hb";
        app.apiVersion = (1u << 22) | (1u << 12); /* Vulkan 1.1 */

        hb_VkInstanceCreateInfo ci;
        memset(&ci, 0, sizeof(ci));
        ci.sType = 1; /* VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO */
        ci.pApplicationInfo = &app;

        VkInstance inst = NULL;
        if (pCreate(&ci, NULL, &inst) == 0 && inst) {
            uint32_t cnt = 0;
            if (pEnum(inst, &cnt, NULL) == 0 && cnt > 0) {
                if (cnt > 4) cnt = 4;
                VkPhysicalDevice devs[4];
                if (pEnum(inst, &cnt, devs) == 0 && cnt > 0) {
                    hb_VkPhysicalDeviceProperties props;
                    memset(&props, 0, sizeof(props));
                    pProps(devs[0], &props);
                    *out_vendor = props.vendorID;
                    *out_dev_id = props.deviceID;
                    *out_ok = 1;
                    if (out_name && name_cap > 0) {
                        /* Sanitize quotes/backslashes for safe JSON embedding */
                        size_t j = 0;
                        for (size_t i = 0; props.deviceName[i] && j + 1 < name_cap; i++) {
                            char c = props.deviceName[i];
                            if (c == '"' || c == '\\') continue;
                            if ((unsigned char)c >= 0x20 && (unsigned char)c < 0x7f) out_name[j++] = c;
                        }
                        out_name[j] = '\0';
                    }
                }
            }
            pDestroy(inst, NULL);
        }
    }
    dlclose(vk);
}

char *hb_run_keystore_binder_json_alloc(void) {
    uint64_t t0 = hb_monotonic_us();

    int binder_avail = 0;
    int svc_ok = 0, tee_singleton = -1;
    int32_t svc_ver = -1, svc_ver_st = -1, svc_hash_st = -1;
    int32_t tee_ver = -1, tee_ver_st = -1, tee_hash_st = -1, tee_tx_st = -1, tee_exc = -1;
    int32_t sb_ver  = -1, sb_ver_st  = -1, sb_hash_st  = -1, sb_tx_st  = -1, sb_exc  = -1;
    int tee_ok = 0, sb_ok = 0;
    char svc_hash[96] = "", tee_hash[96] = "", sb_hash[96] = "";

    pthread_once(&s_binder_once, hb_init_binder_once);
    if (s_bapi_base_ok) {
        const binder_api_t *api = &s_bapi.base;
        binder_avail = 1;
        AIBinder *svc = api->checkService("android.system.keystore2.IKeystoreService/default");
        if (svc && s_cls_svc && s_cls_sl) {
            svc_ok = 1;
            (void)api->associateClass(svc, s_cls_svc);
            binder_query_meta(api, svc, &svc_ver, svc_hash, sizeof(svc_hash), &svc_ver_st, &svc_hash_st);

            int32_t tx2 = -1, exc2 = -1;
            AIBinder *sl_tee_1 = binder_get_security_level(api, svc, 1 /*TEE*/, &tee_tx_st, &tee_exc);
            AIBinder *sl_tee_2 = binder_get_security_level(api, svc, 1 /*TEE*/, &tx2, &exc2);
            if (sl_tee_1) {
                tee_ok = 1;
                (void)api->associateClass(sl_tee_1, s_cls_sl);
                binder_query_meta(api, sl_tee_1, &tee_ver, tee_hash, sizeof(tee_hash), &tee_ver_st, &tee_hash_st);
                if (sl_tee_2) {
                    tee_singleton = (sl_tee_1 == sl_tee_2) ? 1 : 0;
                }
            }
            if (sl_tee_2) api->decStrong(sl_tee_2);
            if (sl_tee_1) api->decStrong(sl_tee_1);

            AIBinder *sl_sb = binder_get_security_level(api, svc, 2 /*STRONGBOX*/, &sb_tx_st, &sb_exc);
            if (sl_sb) {
                sb_ok = 1;
                (void)api->associateClass(sl_sb, s_cls_sl);
                binder_query_meta(api, sl_sb, &sb_ver, sb_hash, sizeof(sb_hash), &sb_ver_st, &sb_hash_st);
                api->decStrong(sl_sb);
            }

            api->decStrong(svc);
        }
    }

    uint32_t gpu_vendor = 0, gpu_dev_id = 0;
    int gpu_ok = 0;
    char gpu_name[128] = "";
    query_vulkan_gpu(&gpu_vendor, &gpu_dev_id, gpu_name, sizeof(gpu_name), &gpu_ok);

    char esc_svc_hash[192], esc_tee_hash[192], esc_sb_hash[192], esc_gpu[256];
    hb_json_escape_str(svc_hash, esc_svc_hash, sizeof(esc_svc_hash));
    hb_json_escape_str(tee_hash, esc_tee_hash, sizeof(esc_tee_hash));
    hb_json_escape_str(sb_hash, esc_sb_hash, sizeof(esc_sb_hash));
    hb_json_escape_str(gpu_name, esc_gpu, sizeof(esc_gpu));

    uint64_t dur = hb_monotonic_us() - t0;
    char *out = (char *)malloc(2048);
    if (out) {
        snprintf(out, 2048,
            "{"
            "\"durationUs\":%llu,\"binderAvail\":%s,\"svcOk\":%s,"
            "\"svcVer\":%d,\"svcVerSt\":%d,\"svcHash\":\"%s\",\"svcHashSt\":%d,"
            "\"teeOk\":%s,\"teeTxSt\":%d,\"teeExc\":%d,\"teeSingleton\":%d,"
            "\"teeVer\":%d,\"teeVerSt\":%d,\"teeHash\":\"%s\",\"teeHashSt\":%d,"
            "\"sbOk\":%s,\"sbTxSt\":%d,\"sbExc\":%d,"
            "\"sbVer\":%d,\"sbVerSt\":%d,\"sbHash\":\"%s\",\"sbHashSt\":%d,"
            "\"gpuOk\":%s,\"gpuVendorId\":\"0x%x\",\"gpuDeviceId\":\"0x%x\",\"gpuName\":\"%s\""
            "}",
            (unsigned long long)dur,
            binder_avail ? "true" : "false", svc_ok ? "true" : "false",
            svc_ver, svc_ver_st, esc_svc_hash, svc_hash_st,
            tee_ok ? "true" : "false", tee_tx_st, tee_exc, tee_singleton,
            tee_ver, tee_ver_st, esc_tee_hash, tee_hash_st,
            sb_ok ? "true" : "false", sb_tx_st, sb_exc,
            sb_ver, sb_ver_st, esc_sb_hash, sb_hash_st,
            gpu_ok ? "true" : "false", gpu_vendor, gpu_dev_id, esc_gpu);
    }
    return out;
}

/* ============================================================================
 * [A9] OhMyKeymint / Keystore2 Binder Honeypot Oracle (OMK-1 / OMK-2 / OMK-4 / OMK-5)
 *
 * Strictly non-root u:r:untrusted_app (Seccomp=2) direct libbinder_ndk probe:
 *  - OMK-1: Synthetic IKeystoreOperation abort() -> finish() empty exception body
 *  - OMK-2: EX_SERVICE_SPECIFIC exception chain forensic markers across 5 RPCs
 *           (db.rs, "Update failed for AppUid(", "alias_present=...blob_present=",
 *            rsbinder ResponseCode/ErrorCode formatting)
 *  - OMK-4: Direct Binder 15x 16B AES-128-GCM update() artificial delay floor
 *  - OMK-5: QTI SoC-gated 17-op concurrent slot prune + TAG_MIN_SECONDS_BETWEEN_OPS
 * ============================================================================ */

#define HB_A9_TX_GET_KEY_ENTRY       2u
#define HB_A9_TX_DELETE_KEY          5u
#define HB_A9_TX_SL_CREATE_OP        1u
#define HB_A9_TX_SL_GENERATE_KEY     2u
#define HB_A9_TX_SL_IMPORT_WRAPPED   4u
#define HB_A9_TX_OP_UPDATE_AAD       1u
#define HB_A9_TX_OP_UPDATE           2u
#define HB_A9_TX_OP_FINISH           3u
#define HB_A9_TX_OP_ABORT            4u

typedef struct {
    char buf[4096];
    int32_t len;
} a9_sbuf_t;

static bool a9_str_alloc(void *data, int32_t len, char **out) {
    a9_sbuf_t *s = (a9_sbuf_t *)data;
    if (!s) return false;
    if (len < 0) {
        s->buf[0] = '\0';
        s->len = 0;
        if (out) *out = NULL;
        return true;
    }
    if (!out || (size_t)len >= sizeof(s->buf)) {
        return false;
    }
    s->len = len;
    *out = s->buf;
    return true;
}

typedef struct {
    int32_t tag;
    int32_t union_idx;
    int64_t val;
    const uint8_t *blob;
    int32_t blob_len;
} a9_kp_t;

static void a9_write_key_desc(const a9_bapi_t *a, AParcel *p, int32_t domain, int64_t nspace, const char *alias) {
    a->base.writeInt32(p, 1);
    int32_t start = a->getPos(p);
    a->base.writeInt32(p, 0);
    a->base.writeInt32(p, domain);
    a->writeInt64(p, nspace);
    if (alias) a->writeString(p, alias, (int32_t)strlen(alias));
    else a->writeString(p, NULL, -1);
    a->writeBytes(p, NULL, -1);
    int32_t end = a->getPos(p);
    a->setPos(p, start);
    a->base.writeInt32(p, end - start);
    a->setPos(p, end);
}

static void a9_write_key_param(const a9_bapi_t *a, AParcel *p, const a9_kp_t *k) {
    a->base.writeInt32(p, 1);
    int32_t start = a->getPos(p);
    a->base.writeInt32(p, 0);
    a->base.writeInt32(p, k->tag);
    /* KeyParameterValue AIDL union inside parcelable: non-null(1) + union_tag + payload */
    a->base.writeInt32(p, 1);
    a->base.writeInt32(p, k->union_idx);
    if (k->union_idx == 10) a->writeBool(p, k->val != 0);
    else if (k->union_idx == 12 || k->union_idx == 13) a->writeInt64(p, k->val);
    else if (k->union_idx == 14) a->writeBytes(p, (const int8_t *)k->blob, k->blob_len);
    else a->base.writeInt32(p, (int32_t)k->val);
    int32_t end = a->getPos(p);
    a->setPos(p, start);
    a->base.writeInt32(p, end - start);
    a->setPos(p, end);
}

static void a9_write_kp_array(const a9_bapi_t *a, AParcel *p, const a9_kp_t *arr, int n) {
    a->base.writeInt32(p, n);
    for (int i = 0; i < n; i++) a9_write_key_param(a, p, &arr[i]);
}

static void a9_json_escape(const char *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    size_t j = 0;
    if (src) {
        for (size_t i = 0; src[i] != '\0' && j + 2 < dst_cap; i++) {
            unsigned char c = (unsigned char)src[i];
            if (c == '\n' || c == '\r') {
                dst[j++] = '|';
            } else if (c == '"' || c == '\\') {
                if (j + 3 >= dst_cap) break;
                dst[j++] = '\\';
                dst[j++] = (char)c;
            } else if (c >= 0x20 && c < 0x7f) {
                dst[j++] = (char)c;
            }
        }
    }
    dst[j] = '\0';
}

static int a9_read_status_exc(const a9_bapi_t *a, const AParcel *out,
                              int32_t *out_exc, int32_t *out_serr, int32_t *out_psz,
                              int *out_str_ok, int32_t *out_raw_len,
                              char *out_msg, size_t msg_cap) {
    *out_exc = -999;
    *out_serr = 0;
    if (out_psz) *out_psz = (out && a->getDataSize) ? a->getDataSize(out) : -1;
    if (out_str_ok) *out_str_ok = 0;
    if (out_raw_len) *out_raw_len = -1;
    if (out_msg && msg_cap > 0) out_msg[0] = '\0';
    if (!out) return -1;
    if (a->base.readInt32(out, out_exc) != 0) return -1;
    if (*out_exc == 0) {
        if (out_str_ok) *out_str_ok = 1;
        if (out_raw_len) *out_raw_len = 0;
        return 0;
    }
    a9_sbuf_t s;
    memset(&s, 0, sizeof(s));
    s.len = -1;
    binder_status_t rst = a->base.readString(out, &s, a9_str_alloc);
    if (rst == 0) {
        if (out_str_ok) *out_str_ok = 1;
        if (out_raw_len) *out_raw_len = (int32_t)strlen(s.buf);
        if (out_msg && msg_cap > 0) {
            size_t j = 0;
            for (size_t i = 0; s.buf[i] != '\0' && j + 1 < msg_cap; i++) {
                char c = s.buf[i];
                out_msg[j++] = (c == '\n' || c == '\r') ? '|' : c;
            }
            out_msg[j] = '\0';
        }
        if (*out_exc == -8) {
            int32_t hdr = 0;
            if (a->base.readInt32(out, &hdr) == 0) {
                if (hdr == 0) {
                    a->base.readInt32(out, out_serr);
                } else if (hdr > 0 && a->getPos && a->setPos && a->getDataSize) {
                    int32_t cur = a->getPos(out);
                    int32_t dsz = a->getDataSize(out);
                    if (cur >= 0 && hdr <= dsz - cur) {
                        a->setPos(out, cur + hdr);
                        a->base.readInt32(out, out_serr);
                    }
                } else {
                    *out_serr = hdr;
                }
            }
        }
    }
    return 0;
}

static void a9_del_key(const a9_bapi_t *a, AIBinder *svc, const char *alias,
                       int32_t *out_exc, int32_t *out_serr, int32_t *out_psz,
                       char *msg, size_t mcap) {
    AParcel *in = NULL, *out = NULL;
    if (a->base.prepareTx(svc, &in) != 0) return;
    a9_write_key_desc(a, in, 0, -1, alias);
    binder_status_t st = a->base.transact(svc, HB_A9_TX_DELETE_KEY, &in, &out, 0);
    if (out_exc && out_serr) {
        if (st == 0 && out) a9_read_status_exc(a, out, out_exc, out_serr, out_psz, NULL, NULL, msg, mcap);
        else { *out_exc = st; *out_serr = st; if (out_psz) *out_psz = -1; if (msg && mcap) msg[0] = '\0'; }
    }
    if (out) a->base.delParcel(out);
}

static int a9_gen_key(const a9_bapi_t *a, AIBinder *sl, const char *alias,
                      const a9_kp_t *kps, int nkp,
                      int32_t *out_exc, int32_t *out_serr, char *msg, size_t mcap) {
    AParcel *in = NULL, *out = NULL;
    if (a->base.prepareTx(sl, &in) != 0) { *out_exc = -1; *out_serr = -1; return -1; }
    a9_write_key_desc(a, in, 0, -1, alias);
    a->base.writeInt32(in, 0); /* null attestationKey */
    a9_write_kp_array(a, in, kps, nkp);
    a->base.writeInt32(in, 0); /* flags */
    int8_t empty[1] = {0};
    a->writeBytes(in, empty, 0); /* non-null empty entropy */
    binder_status_t st = a->base.transact(sl, HB_A9_TX_SL_GENERATE_KEY, &in, &out, 0);
    if (st == 0 && out) a9_read_status_exc(a, out, out_exc, out_serr, NULL, NULL, NULL, msg, mcap);
    else { *out_exc = st; *out_serr = st; if (msg && mcap) msg[0] = '\0'; }
    if (out) a->base.delParcel(out);
    return (*out_exc == 0) ? 0 : -1;
}

static AIBinder *a9_create_op(const a9_bapi_t *a, AIBinder *sl, const char *alias,
                              const a9_kp_t *kps, int nkp,
                              int32_t *out_exc, int32_t *out_serr) {
    AParcel *in = NULL, *out = NULL;
    AIBinder *op = NULL;
    if (a->base.prepareTx(sl, &in) != 0) { *out_exc = -1; *out_serr = -1; return NULL; }
    a9_write_key_desc(a, in, 0, -1, alias);
    a9_write_kp_array(a, in, kps, nkp);
    a->writeBool(in, false);
    binder_status_t st = a->base.transact(sl, HB_A9_TX_SL_CREATE_OP, &in, &out, 0);
    if (st == 0 && out) {
        a9_read_status_exc(a, out, out_exc, out_serr, NULL, NULL, NULL, NULL, 0);
        if (*out_exc == 0) {
            int32_t nn = 0, p2 = 0;
            if (a->base.readInt32(out, &nn) == 0 && nn == 1) {
                a->base.readInt32(out, &p2);
                a->base.readBinder(out, &op);
            }
        }
    } else {
        *out_exc = st; *out_serr = st;
    }
    if (out) a->base.delParcel(out);
    return op;
}

static void a9_op_abort(const a9_bapi_t *a, AIBinder *op) {
    if (!op) return;
    AParcel *in = NULL, *out = NULL;
    if (a->base.prepareTx(op, &in) != 0) return;
    a->base.transact(op, HB_A9_TX_OP_ABORT, &in, &out, 0);
    if (out) a->base.delParcel(out);
}

static int a9_cmp_u64(const void *x, const void *y) {
    uint64_t a = *(const uint64_t *)x, b = *(const uint64_t *)y;
    return (a > b) - (a < b);
}

char *hb_run_omk_binder_oracle_json_alloc(int run_qti_slots) {
    uint64_t t0 = hb_monotonic_us();

    int avail = 0;
    int32_t get_miss_exc = -1, get_miss_serr = 0, get_miss_psz = -1, get_miss_raw_len = -1;
    int32_t del_miss_exc = -1, del_miss_serr = 0, del_miss_psz = -1;
    int32_t aad_exc = -1, aad_serr = 0;
    int32_t faa_tx_st = -1, faa_exc = -1, faa_serr = 0, faa_psz = -1, faa_raw_len = -1;
    int faa_str_ok = 0;
    int32_t wrap_exc = -1, wrap_serr = 0;
    int32_t ch256_exc = -1, ch256_serr = 0;

    int aes_ok_cnt = 0;
    uint64_t aes_min = 0, aes_p50 = 0, aes_avg = 0, aes_max = 0, aes_spread = 0;
    int aes_in_band = 0;

    int qti_probed = 0;
    int32_t msbo_gen_exc = -99, msbo_gen_serr = 0;
    int32_t early_boot_gen_exc = -99, early_boot_gen_serr = 0;
    int32_t early_boot_op_exc = -99, early_boot_op_serr = 0;
    int slot17_opened = 0;
    int32_t slot17_op0_exc = -99, slot17_op0_serr = 0;
    int slot35_opened = 0;
    int32_t slot35_op0_exc = -99, slot35_op0_serr = 0;
    uint64_t binder_rtt_p50 = 0;

    char get_miss_msg[384] = "";
    char del_miss_msg[384] = "";
    char aad_msg[384] = "";
    char faa_msg[384] = "";
    char wrap_msg[384] = "";
    char ch256_msg[384] = "";

    /* Hard & corroborating boolean indicators computed directly from full raw messages */
    int hit_db_rs = 0;
    int hit_wrap_redacted = 0;
    int hit_faa_empty = 0;
    int hit_rsbinder_fmt = 0;
    int hit_ch256_omk_fmt = 0;

    pthread_once(&s_binder_once, hb_init_binder_once);
    if (s_bapi_a9_ok) {
        const a9_bapi_t api = s_bapi;
        AIBinder *svc = api.base.checkService("android.system.keystore2.IKeystoreService/default");
        if (svc && s_cls_svc && s_cls_sl && s_cls_op) {
            (void)api.base.associateClass(svc, s_cls_svc);
            int32_t sl_tx = -1, sl_exc = -1;
            AIBinder *sl = binder_get_security_level(&api.base, svc, 1 /*TEE*/, &sl_tx, &sl_exc);
            if (sl) {
                avail = 1;
                (void)api.base.associateClass(sl, s_cls_sl);

                /* 0. [A9+] Null-TA Binder RTT baseline (5x getInterfaceVersion median) */
                {
                    uint64_t rtts[5];
                    int rtt_cnt = 0;
                    for (int r = 0; r < 5; r++) {
                        uint64_t u0 = hb_monotonic_us();
                        AParcel *in = NULL, *out = NULL;
                        if (api.base.prepareTx(sl, &in) == 0) {
                            binder_status_t st = api.base.transact(sl, HB_TX_GET_INTERFACE_VERSION, &in, &out, 0);
                            if (st == 0) rtts[rtt_cnt++] = hb_monotonic_us() - u0;
                            if (out) api.base.delParcel(out);
                        }
                    }
                    if (rtt_cnt > 0) {
                        qsort(rtts, (size_t)rtt_cnt, sizeof(uint64_t), a9_cmp_u64);
                        binder_rtt_p50 = rtts[rtt_cnt / 2];
                    }
                }

                    /* 1. [OMK-2a] getKeyEntry(nonexistent) */
                    {
                        char full_msg[1536] = "";
                        AParcel *in = NULL, *out = NULL;
                        if (api.base.prepareTx(svc, &in) == 0) {
                            a9_write_key_desc(&api, in, 0, -1, "hb_a9_nonexistent_9f3a");
                            binder_status_t st = api.base.transact(svc, HB_A9_TX_GET_KEY_ENTRY, &in, &out, 0);
                            if (st == 0 && out) {
                                int str_ok = 0;
                                a9_read_status_exc(&api, out, &get_miss_exc, &get_miss_serr, &get_miss_psz,
                                                   &str_ok, &get_miss_raw_len, full_msg, sizeof(full_msg));
                            }
                            if (out) api.base.delParcel(out);
                        }
                        if (strstr(full_msg, "keystore2/src/db.rs") != NULL) hit_db_rs = 1;
                        if (strstr(full_msg, "Error::Rc(ResponseCode(") != NULL) hit_rsbinder_fmt = 1;
                        snprintf(get_miss_msg, sizeof(get_miss_msg), "%s", full_msg);
                    }

                    /* 2. [OMK-2b] deleteKey(nonexistent) */
                    {
                        char full_msg[1536] = "";
                        a9_del_key(&api, svc, "hb_a9_nonexistent_9f3a", &del_miss_exc, &del_miss_serr,
                                   &del_miss_psz, full_msg, sizeof(full_msg));
                        if (strstr(full_msg, "keystore2/src/db.rs") != NULL) hit_db_rs = 1;
                        if (strstr(full_msg, "Error::Rc(ResponseCode(") != NULL) hit_rsbinder_fmt = 1;
                        snprintf(del_miss_msg, sizeof(del_miss_msg), "%s", full_msg);
                    }

                    /* 3. [OMK-1 + OMK-2c] EC-P256 op -> updateAad() -> abort() -> finish() */
                    const uint8_t payload16[16] = {
                        0x48,0x42,0x41,0x39,0x01,0x02,0x03,0x04,
                        0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c
                    };
                    a9_kp_t ec_gen[] = {
                        { 0x10000002, 1, 3, NULL, 0 },     /* ALGORITHM = EC(3) */
                        { 0x20000001, 7, 2, NULL, 0 },     /* PURPOSE = SIGN(2) */
                        { 0x30000003, 11, 256, NULL, 0 },  /* KEY_SIZE = 256 */
                        { 0x1000000a, 5, 1, NULL, 0 },     /* EC_CURVE = P_256(1) */
                        { 0x20000005, 4, 4, NULL, 0 },     /* DIGEST = SHA_2_256(4) */
                        { 0x700001f7, 10, 1, NULL, 0 },    /* NO_AUTH_REQUIRED = true */
                    };
                    a9_kp_t ec_op[] = {
                        { 0x20000001, 7, 2, NULL, 0 },
                        { 0x20000005, 4, 4, NULL, 0 },
                    };

                    a9_del_key(&api, svc, "hb_a9_ec", NULL, NULL, NULL, NULL, 0);
                    int32_t ec_exc = -1, ec_serr = 0;
                    if (a9_gen_key(&api, sl, "hb_a9_ec", ec_gen, 6, &ec_exc, &ec_serr, NULL, 0) == 0) {
                        int32_t op_exc = -1, op_serr = 0;
                        AIBinder *op = a9_create_op(&api, sl, "hb_a9_ec", ec_op, 2, &op_exc, &op_serr);
                        if (op) {
                            (void)api.base.associateClass(op, s_cls_op);

                            /* [OMK-2c] updateAad on EC-SIGN op */
                            {
                                char full_msg[1536] = "";
                                AParcel *in = NULL, *out = NULL;
                                if (api.base.prepareTx(op, &in) == 0) {
                                    api.writeBytes(in, (const int8_t *)payload16, 16);
                                    binder_status_t st = api.base.transact(op, HB_A9_TX_OP_UPDATE_AAD, &in, &out, 0);
                                    if (st == 0 && out) {
                                        a9_read_status_exc(&api, out, &aad_exc, &aad_serr, NULL,
                                                           NULL, NULL, full_msg, sizeof(full_msg));
                                    }
                                    if (out) api.base.delParcel(out);
                                }
                                if (strstr(full_msg, "Error::Km(ErrorCode(") != NULL) hit_rsbinder_fmt = 1;
                                snprintf(aad_msg, sizeof(aad_msg), "%s", full_msg);
                            }

                            /* [OMK-1] abort() then finish() on the exact same IKeystoreOperation binder */
                            a9_op_abort(&api, op);
                            {
                                char full_msg[1536] = "";
                                AParcel *in = NULL, *out = NULL;
                                if (api.base.prepareTx(op, &in) == 0) {
                                    api.writeBytes(in, (const int8_t *)payload16, 16);
                                    api.writeBytes(in, NULL, -1);
                                    faa_tx_st = api.base.transact(op, HB_A9_TX_OP_FINISH, &in, &out, 0);
                                    if (faa_tx_st == 0 && out) {
                                        a9_read_status_exc(&api, out, &faa_exc, &faa_serr, &faa_psz,
                                                           &faa_str_ok, &faa_raw_len, full_msg, sizeof(full_msg));
                                    }
                                    if (out) api.base.delParcel(out);
                                }
                                snprintf(faa_msg, sizeof(faa_msg), "%s", full_msg);
                                /* Zero-FP guard: require keystore2 DOES emit normal error strings on this
                                 * device (get_miss_raw_len >= 20), readString succeeded cleanly, and
                                 * finish-after-abort returned bare EX_SERVICE_SPECIFIC(-28) with empty msg! */
                                if (faa_tx_st == 0 && faa_exc == -8 && faa_serr == -28 &&
                                    faa_str_ok && faa_raw_len == 0 && faa_psz > 0 && faa_psz <= 24 &&
                                    get_miss_raw_len >= 20) {
                                    hit_faa_empty = 1;
                                }
                            }
                            api.base.decStrong(op);
                        }

                        /* 4. [OMK-2d] importWrappedKey with null blob */
                        {
                            char full_msg[1536] = "";
                            AParcel *in = NULL, *out = NULL;
                            if (api.base.prepareTx(sl, &in) == 0) {
                                a9_write_key_desc(&api, in, 0, -1, "hb_a9_wrap");
                                a9_write_key_desc(&api, in, 0, -1, "hb_a9_ec");
                                api.writeBytes(in, (const int8_t *)payload16, 16);
                                a9_write_kp_array(&api, in, ec_op, 2);
                                api.base.writeInt32(in, 0); /* empty AuthenticatorSpec[] */
                                binder_status_t st = api.base.transact(sl, HB_A9_TX_SL_IMPORT_WRAPPED, &in, &out, 0);
                                if (st == 0 && out) {
                                    a9_read_status_exc(&api, out, &wrap_exc, &wrap_serr, NULL,
                                                       NULL, NULL, full_msg, sizeof(full_msg));
                                }
                                if (out) api.base.delParcel(out);
                            }
                            if (strstr(full_msg, "alias_present=") != NULL &&
                                strstr(full_msg, "blob_present=") != NULL) {
                                hit_wrap_redacted = 1;
                            }
                            if (strstr(full_msg, "Error::Km(ErrorCode(") != NULL) hit_rsbinder_fmt = 1;
                            snprintf(wrap_msg, sizeof(wrap_msg), "%s", full_msg);
                        }

                        /* 5. [OMK-5 + A9+] Dynamic slot prune (17 & 35 slots) + MIN_SECONDS_BETWEEN_OPS */
                        if (run_qti_slots) {
                            qti_probed = 1;
                            AIBinder *bops[35];
                            memset(bops, 0, sizeof(bops));
                            for (int k = 0; k < 35; k++) {
                                int32_t ke = -1, ks = 0;
                                bops[k] = a9_create_op(&api, sl, "hb_a9_ec", ec_op, 2, &ke, &ks);
                                if (!bops[k]) break;
                                (void)api.base.associateClass(bops[k], s_cls_op);
                                if (k < 17) slot17_opened = k + 1;
                                slot35_opened = k + 1;
                                if (k == 16 && bops[0]) {
                                    AParcel *in = NULL, *out = NULL;
                                    if (api.base.prepareTx(bops[0], &in) == 0) {
                                        api.writeBytes(in, (const int8_t *)payload16, 1);
                                        if (api.base.transact(bops[0], HB_A9_TX_OP_UPDATE, &in, &out, 0) == 0 && out) {
                                            a9_read_status_exc(&api, out, &slot17_op0_exc, &slot17_op0_serr,
                                                               NULL, NULL, NULL, NULL, 0);
                                        }
                                        if (out) api.base.delParcel(out);
                                    }
                                }
                            }
                            if (slot35_opened == 35 && bops[1]) {
                                AParcel *in = NULL, *out = NULL;
                                if (api.base.prepareTx(bops[1], &in) == 0) {
                                    api.writeBytes(in, (const int8_t *)payload16, 1);
                                    if (api.base.transact(bops[1], HB_A9_TX_OP_UPDATE, &in, &out, 0) == 0 && out) {
                                        a9_read_status_exc(&api, out, &slot35_op0_exc, &slot35_op0_serr,
                                                           NULL, NULL, NULL, NULL, 0);
                                    }
                                    if (out) api.base.delParcel(out);
                                }
                            }
                            for (int k = 0; k < 35; k++) {
                                if (bops[k]) {
                                    a9_op_abort(&api, bops[k]);
                                    api.base.decStrong(bops[k]);
                                }
                            }

                            /* TAG_MIN_SECONDS_BETWEEN_OPS = 5 (0x30000193) */
                            a9_kp_t msbo_gen[7];
                            memcpy(msbo_gen, ec_gen, sizeof(ec_gen));
                            msbo_gen[6] = (a9_kp_t){ 0x30000193, 11, 5, NULL, 0 };
                            a9_del_key(&api, svc, "hb_a9_msbo", NULL, NULL, NULL, NULL, 0);
                            (void)a9_gen_key(&api, sl, "hb_a9_msbo", msbo_gen, 7,
                                             &msbo_gen_exc, &msbo_gen_serr, NULL, 0);
                            a9_del_key(&api, svc, "hb_a9_msbo", NULL, NULL, NULL, NULL, 0);
                        }
                    }
                    a9_del_key(&api, svc, "hb_a9_ec", NULL, NULL, NULL, NULL, 0);

                    /* 5b. [A9+] TAG_EARLY_BOOT_ONLY (0x70000131) negative semantic oracle:
                     * Per AOSP KeyMint spec, generateKey() may succeed at any time, whereas
                     * createOperation()/begin() MUST fail with EARLY_BOOT_ENDED (-73) after boot! */
                    {
                        a9_kp_t eb_gen[7];
                        memcpy(eb_gen, ec_gen, sizeof(ec_gen));
                        eb_gen[6] = (a9_kp_t){ 0x70000131, 10, 1, NULL, 0 };
                        a9_del_key(&api, svc, "hb_a9_eb", NULL, NULL, NULL, NULL, 0);
                        if (a9_gen_key(&api, sl, "hb_a9_eb", eb_gen, 7,
                                       &early_boot_gen_exc, &early_boot_gen_serr, NULL, 0) == 0) {
                            AIBinder *eb_op = a9_create_op(&api, sl, "hb_a9_eb", ec_op, 2,
                                                           &early_boot_op_exc, &early_boot_op_serr);
                            if (eb_op) {
                                (void)api.base.associateClass(eb_op, s_cls_op);
                                a9_op_abort(&api, eb_op);
                                api.base.decStrong(eb_op);
                            }
                        }
                        a9_del_key(&api, svc, "hb_a9_eb", NULL, NULL, NULL, NULL, 0);
                    }

                    /* 6. [OMK-2e] Oversized 256B ATTESTATION_CHALLENGE */
                    {
                        uint8_t bigch[256];
                        memset(bigch, 0x41, sizeof(bigch));
                        a9_kp_t big_gen[7];
                        memcpy(big_gen, ec_gen, sizeof(ec_gen));
                        big_gen[6] = (a9_kp_t){ 0x900002c4, 14, 0, bigch, 256 };
                        char full_msg[1536] = "";
                        a9_del_key(&api, svc, "hb_a9_ch256", NULL, NULL, NULL, NULL, 0);
                        (void)a9_gen_key(&api, sl, "hb_a9_ch256", big_gen, 7,
                                         &ch256_exc, &ch256_serr, full_msg, sizeof(full_msg));
                        a9_del_key(&api, svc, "hb_a9_ch256", NULL, NULL, NULL, NULL, 0);
                        if (strstr(full_msg, "While generating without a provided attestation key and parameter tags:") != NULL) {
                            hit_ch256_omk_fmt = 1;
                        }
                        if (strstr(full_msg, "Error::Km(ErrorCode(") != NULL) hit_rsbinder_fmt = 1;
                        snprintf(ch256_msg, sizeof(ch256_msg), "%s", full_msg);
                    }

                    /* 7. [OMK-4] AES-128-GCM 15x 16B direct Binder update() timing distribution */
                    {
                        a9_kp_t aes_gen[] = {
                            { 0x10000002, 1, 32, NULL, 0 },    /* AES(32) */
                            { 0x20000001, 7, 0, NULL, 0 },     /* ENCRYPT(0) */
                            { 0x30000003, 11, 128, NULL, 0 },  /* KEY_SIZE = 128 */
                            { 0x20000004, 2, 32, NULL, 0 },    /* BLOCK_MODE = GCM(32) */
                            { 0x20000006, 3, 1, NULL, 0 },     /* PADDING = NONE(1) */
                            { 0x30000008, 11, 128, NULL, 0 },  /* MIN_MAC_LENGTH = 128 */
                            { 0x700001f7, 10, 1, NULL, 0 },    /* NO_AUTH_REQUIRED = true */
                        };
                        a9_kp_t aes_op[] = {
                            { 0x20000001, 7, 0, NULL, 0 },
                            { 0x20000004, 2, 32, NULL, 0 },
                            { 0x20000006, 3, 1, NULL, 0 },
                            { 0x300003eb, 11, 128, NULL, 0 },  /* MAC_LENGTH = 128 */
                        };
                        a9_del_key(&api, svc, "hb_a9_aes", NULL, NULL, NULL, NULL, 0);
                        int32_t ag_exc = -1, ag_serr = 0;
                        if (a9_gen_key(&api, sl, "hb_a9_aes", aes_gen, 7, &ag_exc, &ag_serr, NULL, 0) == 0) {
                            int32_t ao_exc = -1, ao_serr = 0;
                            AIBinder *aop = a9_create_op(&api, sl, "hb_a9_aes", aes_op, 4, &ao_exc, &ao_serr);
                            if (aop) {
                                (void)api.base.associateClass(aop, s_cls_op);
                                uint64_t times[15];
                                uint64_t sum = 0;
                                for (int r = 0; r < 15; r++) {
                                    uint64_t u0 = hb_monotonic_us();
                                    AParcel *in = NULL, *out = NULL;
                                    int32_t ue = -1, us = 0;
                                    if (api.base.prepareTx(aop, &in) == 0) {
                                        api.writeBytes(in, (const int8_t *)payload16, 16);
                                        if (api.base.transact(aop, HB_A9_TX_OP_UPDATE, &in, &out, 0) == 0 && out) {
                                            a9_read_status_exc(&api, out, &ue, &us, NULL, NULL, NULL, NULL, 0);
                                        }
                                        if (out) api.base.delParcel(out);
                                    }
                                    uint64_t udt = hb_monotonic_us() - u0;
                                    if (ue == 0) {
                                        times[aes_ok_cnt++] = udt;
                                        sum += udt;
                                        if (udt >= 8000ULL && udt <= 28000ULL) aes_in_band++;
                                    }
                                }
                                if (aes_ok_cnt > 0) {
                                    qsort(times, (size_t)aes_ok_cnt, sizeof(uint64_t), a9_cmp_u64);
                                    aes_min = times[0];
                                    aes_p50 = times[aes_ok_cnt / 2];
                                    aes_max = times[aes_ok_cnt - 1];
                                    aes_avg = sum / (uint64_t)aes_ok_cnt;
                                    aes_spread = aes_max - aes_min;
                                }
                                a9_op_abort(&api, aop);
                                api.base.decStrong(aop);
                            }
                        }
                        a9_del_key(&api, svc, "hb_a9_aes", NULL, NULL, NULL, NULL, 0);
                    }

                    api.base.decStrong(sl);
                }
                api.base.decStrong(svc);
            }
        }

    char esc_get[512], esc_del[512], esc_aad[512], esc_faa[512], esc_wrap[512], esc_ch[512];
    a9_json_escape(get_miss_msg, esc_get, sizeof(esc_get));
    a9_json_escape(del_miss_msg, esc_del, sizeof(esc_del));
    a9_json_escape(aad_msg, esc_aad, sizeof(esc_aad));
    a9_json_escape(faa_msg, esc_faa, sizeof(esc_faa));
    a9_json_escape(wrap_msg, esc_wrap, sizeof(esc_wrap));
    a9_json_escape(ch256_msg, esc_ch, sizeof(esc_ch));

    uint64_t dur = hb_monotonic_us() - t0;
    size_t cap = 8192;
    char *out = (char *)malloc(cap);
    if (out) {
        snprintf(out, cap,
            "{"
            "\"durationUs\":%llu,\"avail\":%s,\"binderRttP50Us\":%llu,"
            "\"hitFaaEmpty\":%s,\"hitDbRs\":%s,\"hitWrapRedacted\":%s,"
            "\"hitRsbinderFmt\":%s,\"hitCh256OmkFmt\":%s,"
            "\"getMissExc\":%d,\"getMissSerr\":%d,\"getMissPsz\":%d,\"getMissRawLen\":%d,\"getMissMsg\":\"%s\","
            "\"delMissExc\":%d,\"delMissSerr\":%d,\"delMissPsz\":%d,\"delMissMsg\":\"%s\","
            "\"aadExc\":%d,\"aadSerr\":%d,\"aadMsg\":\"%s\","
            "\"faaTxSt\":%d,\"faaExc\":%d,\"faaSerr\":%d,\"faaPsz\":%d,\"faaStrOk\":%s,\"faaRawLen\":%d,\"faaMsg\":\"%s\","
            "\"wrapExc\":%d,\"wrapSerr\":%d,\"wrapMsg\":\"%s\","
            "\"ch256Exc\":%d,\"ch256Serr\":%d,\"ch256Msg\":\"%s\","
            "\"aesOkCnt\":%d,\"aesMinUs\":%llu,\"aesP50Us\":%llu,\"aesAvgUs\":%llu,\"aesMaxUs\":%llu,\"aesSpreadUs\":%llu,\"aesInBand\":%d,"
            "\"earlyBootGenExc\":%d,\"earlyBootGenSerr\":%d,\"earlyBootOpExc\":%d,\"earlyBootOpSerr\":%d,"
            "\"qtiProbed\":%s,\"slot17Opened\":%d,\"slot17Op0Exc\":%d,\"slot17Op0Serr\":%d,"
            "\"slot35Opened\":%d,\"slot35Op0Exc\":%d,\"slot35Op0Serr\":%d,\"msboGenExc\":%d,\"msboGenSerr\":%d"
            "}",
            (unsigned long long)dur, avail ? "true" : "false", (unsigned long long)binder_rtt_p50,
            hit_faa_empty ? "true" : "false", hit_db_rs ? "true" : "false",
            hit_wrap_redacted ? "true" : "false",
            hit_rsbinder_fmt ? "true" : "false", hit_ch256_omk_fmt ? "true" : "false",
            get_miss_exc, get_miss_serr, get_miss_psz, get_miss_raw_len, esc_get,
            del_miss_exc, del_miss_serr, del_miss_psz, esc_del,
            aad_exc, aad_serr, esc_aad,
            faa_tx_st, faa_exc, faa_serr, faa_psz, faa_str_ok ? "true" : "false", faa_raw_len, esc_faa,
            wrap_exc, wrap_serr, esc_wrap,
            ch256_exc, ch256_serr, esc_ch,
            aes_ok_cnt, (unsigned long long)aes_min, (unsigned long long)aes_p50,
            (unsigned long long)aes_avg, (unsigned long long)aes_max, (unsigned long long)aes_spread, aes_in_band,
            early_boot_gen_exc, early_boot_gen_serr, early_boot_op_exc, early_boot_op_serr,
            qti_probed ? "true" : "false", slot17_opened, slot17_op0_exc, slot17_op0_serr,
            slot35_opened, slot35_op0_exc, slot35_op0_serr, msbo_gen_exc, msbo_gen_serr);
    }
    return out;
}

/* ============================================================================
 * [A10] H1 / H1b Native Keystore2 getKeyEntry() KeyCharacteristics Reader
 * Parses KeyEntryResponse -> KeyMetadata -> Authorization[] via stable AIDL
 * parcelable framing (start + size jumps) for tags 705/706/718/719/405.
 * ============================================================================ */
typedef struct {
    int32_t os_ver;
    int32_t os_pl;
    int32_t vendor_pl;
    int32_t boot_pl;
    int32_t usage_limit;
} hb_km_level_tags_t;

static void hb_init_level_tags(hb_km_level_tags_t *t) {
    t->os_ver = -1;
    t->os_pl = -1;
    t->vendor_pl = -1;
    t->boot_pl = -1;
    t->usage_limit = -1;
}

static void hb_store_level_tag(hb_km_level_tags_t *t, int32_t tag, int32_t val) {
    switch (tag) {
        case 0x300002c1: t->os_ver = val; break;      /* KM_TAG_OS_VERSION (705) */
        case 0x300002c2: t->os_pl = val; break;       /* KM_TAG_OS_PATCHLEVEL (706) */
        case 0x300002ce: t->vendor_pl = val; break;   /* KM_TAG_VENDOR_PATCHLEVEL (718) */
        case 0x300002cf: t->boot_pl = val; break;     /* KM_TAG_BOOT_PATCHLEVEL (719) */
        case 0x30000195: t->usage_limit = val; break; /* KM_TAG_USAGE_COUNT_LIMIT (405) */
        default: break;
    }
}

char *hb_run_keystore_key_chars_json_alloc(const char *alias) {
    int avail = 0;
    int32_t tx_st = -1, exc = -1, serr = 0;
    int32_t key_sec_level = -1;
    int32_t auth_count = 0;
    int parsed_tags = 0;
    hb_km_level_tags_t tee_t, sb_t, sw_t, ks_t;
    hb_init_level_tags(&tee_t);
    hb_init_level_tags(&sb_t);
    hb_init_level_tags(&sw_t);
    hb_init_level_tags(&ks_t);

    pthread_once(&s_binder_once, hb_init_binder_once);
    if (alias && alias[0] && s_bapi_a9_ok) {
        const a9_bapi_t api = s_bapi;
        AIBinder *svc = api.base.checkService("android.system.keystore2.IKeystoreService/default");
        if (svc && s_cls_svc) {
            (void)api.base.associateClass(svc, s_cls_svc);
            AParcel *in = NULL, *out = NULL;
            if (api.base.prepareTx(svc, &in) == 0) {
                a9_write_key_desc(&api, in, 0 /*DOMAIN_APP*/, -1, alias);
                tx_st = api.base.transact(svc, HB_A9_TX_GET_KEY_ENTRY, &in, &out, 0);
                if (tx_st == 0 && out) {
                    int32_t dsz = api.getDataSize(out);
                    if (a9_read_status_exc(&api, out, &exc, &serr, NULL, NULL, NULL, NULL, 0) == 0 && exc == 0) {
                        int32_t resp_nn = 0;
                        if (api.base.readInt32(out, &resp_nn) == 0 && resp_nn == 1) {
                            int32_t resp_start = api.getPos(out);
                            int32_t resp_sz = 0;
                            if (api.base.readInt32(out, &resp_sz) == 0 && resp_sz >= 4 &&
                                resp_start + resp_sz <= dsz) {
                                /* Field 1: @nullable IKeystoreSecurityLevel iSecurityLevel */
                                AIBinder *sl = NULL;
                                if (api.base.readBinder(out, &sl) == 0) {
                                    if (sl) api.base.decStrong(sl);
                                    /* Field 2: KeyMetadata metadata */
                                    int32_t meta_nn = 0;
                                    if (api.base.readInt32(out, &meta_nn) == 0 && meta_nn == 1) {
                                        int32_t meta_start = api.getPos(out);
                                        int32_t meta_sz = 0;
                                        if (api.base.readInt32(out, &meta_sz) == 0 && meta_sz >= 4 &&
                                            meta_start + meta_sz <= dsz) {
                                            int32_t meta_end = meta_start + meta_sz;
                                            /* Field 2.1: KeyDescriptor key (skip via stable parcelable size) */
                                            int32_t kd_nn = 0;
                                            int ok = (api.base.readInt32(out, &kd_nn) == 0);
                                            if (ok && kd_nn == 1) {
                                                int32_t kd_start = api.getPos(out);
                                                int32_t kd_sz = 0;
                                                ok = (api.base.readInt32(out, &kd_sz) == 0 && kd_sz >= 4 &&
                                                      kd_start + kd_sz <= meta_end);
                                                if (ok) api.setPos(out, kd_start + kd_sz);
                                            }
                                            /* Field 2.2: SecurityLevel keySecurityLevel */
                                            if (ok) ok = (api.base.readInt32(out, &key_sec_level) == 0);
                                            /* Field 2.3: Authorization[] authorizations */
                                            if (ok && api.base.readInt32(out, &auth_count) == 0 &&
                                                auth_count >= 0 && auth_count <= 512) {
                                                avail = 1;
                                                for (int32_t i = 0; i < auth_count; i++) {
                                                    int32_t auth_nn = 0;
                                                    if (api.base.readInt32(out, &auth_nn) != 0) break;
                                                    if (auth_nn != 1) continue;
                                                    int32_t auth_start = api.getPos(out);
                                                    int32_t auth_sz = 0;
                                                    if (api.base.readInt32(out, &auth_sz) != 0 || auth_sz < 4 ||
                                                        auth_start + auth_sz > meta_end) break;
                                                    int32_t auth_end = auth_start + auth_sz;

                                                    int32_t sec_lvl = -1;
                                                    int32_t kp_nn = 0;
                                                    if (api.base.readInt32(out, &sec_lvl) == 0 &&
                                                        api.base.readInt32(out, &kp_nn) == 0 && kp_nn == 1) {
                                                        int32_t kp_start = api.getPos(out);
                                                        int32_t kp_sz = 0;
                                                        if (api.base.readInt32(out, &kp_sz) == 0 && kp_sz >= 8 &&
                                                            kp_start + kp_sz <= auth_end) {
                                                            int32_t kp_end = kp_start + kp_sz;
                                                            int32_t tag = 0;
                                                            if (api.base.readInt32(out, &tag) == 0) {
                                                                int32_t rem = kp_end - api.getPos(out);
                                                                int32_t u_idx = -1, u_val = -1;
                                                                int got_int = 0;
                                                                if (rem == 12) {
                                                                    /* nonNull(1) + union_tag(11=integer) + int32 */
                                                                    int32_t v_nn = 0;
                                                                    if (api.base.readInt32(out, &v_nn) == 0 && v_nn == 1 &&
                                                                        api.base.readInt32(out, &u_idx) == 0 && u_idx == 11 &&
                                                                        api.base.readInt32(out, &u_val) == 0) {
                                                                        got_int = 1;
                                                                    }
                                                                } else if (rem == 8) {
                                                                    /* direct union_tag(11=integer) + int32 */
                                                                    if (api.base.readInt32(out, &u_idx) == 0 && u_idx == 11 &&
                                                                        api.base.readInt32(out, &u_val) == 0) {
                                                                        got_int = 1;
                                                                    }
                                                                }
                                                                if (got_int) {
                                                                    if (sec_lvl == 1) {
                                                                        hb_store_level_tag(&tee_t, tag, u_val);
                                                                        parsed_tags++;
                                                                    } else if (sec_lvl == 2) {
                                                                        hb_store_level_tag(&sb_t, tag, u_val);
                                                                        parsed_tags++;
                                                                    } else if (sec_lvl == 0) {
                                                                        hb_store_level_tag(&sw_t, tag, u_val);
                                                                        parsed_tags++;
                                                                    } else if (sec_lvl == 3) {
                                                                        hb_store_level_tag(&ks_t, tag, u_val);
                                                                        parsed_tags++;
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    api.setPos(out, auth_end);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if (out) api.base.delParcel(out);
            }
            api.base.decStrong(svc);
        }
    }

    char *res = (char *)malloc(1024);
    if (res) {
        snprintf(res, 1024,
            "{"
            "\"avail\":%s,\"txSt\":%d,\"exc\":%d,\"serr\":%d,\"keySecLevel\":%d,"
            "\"authCount\":%d,\"parsedIntTags\":%d,"
            "\"tee\":{\"osVer\":%d,\"osPl\":%d,\"vendorPl\":%d,\"bootPl\":%d,\"usageLimit\":%d},"
            "\"sb\":{\"osVer\":%d,\"osPl\":%d,\"vendorPl\":%d,\"bootPl\":%d,\"usageLimit\":%d},"
            "\"sw\":{\"osVer\":%d,\"osPl\":%d,\"vendorPl\":%d,\"bootPl\":%d,\"usageLimit\":%d},"
            "\"ks\":{\"usageLimit\":%d}"
            "}",
            avail ? "true" : "false", tx_st, exc, serr, key_sec_level,
            auth_count, parsed_tags,
            tee_t.os_ver, tee_t.os_pl, tee_t.vendor_pl, tee_t.boot_pl, tee_t.usage_limit,
            sb_t.os_ver, sb_t.os_pl, sb_t.vendor_pl, sb_t.boot_pl, sb_t.usage_limit,
            sw_t.os_ver, sw_t.os_pl, sw_t.vendor_pl, sw_t.boot_pl, sw_t.usage_limit,
            ks_t.usage_limit);
    }
    return res;
}
