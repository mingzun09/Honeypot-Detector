#define _GNU_SOURCE
#include "hb_internal.h"

#include <dlfcn.h>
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

typedef struct {
    char buf[128];
} str_alloc_ctx_t;

static bool hb_parcel_str_alloc(void *data, int32_t len, char **out) {
    str_alloc_ctx_t *ctx = (str_alloc_ctx_t *)data;
    if (len < 0) {
        ctx->buf[0] = '\0';
        *out = NULL;
        return true;
    }
    if ((size_t)len >= sizeof(ctx->buf)) return false;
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

    void *lib = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (lib) {
        binder_api_t api;
        memset(&api, 0, sizeof(api));
        api.checkService   = (fn_AServiceManager_checkService)dlsym(lib, "AServiceManager_checkService");
        api.defineClass    = (fn_AIBinder_Class_define)dlsym(lib, "AIBinder_Class_define");
        api.associateClass = (fn_AIBinder_associateClass)dlsym(lib, "AIBinder_associateClass");
        api.prepareTx      = (fn_AIBinder_prepareTransaction)dlsym(lib, "AIBinder_prepareTransaction");
        api.transact       = (fn_AIBinder_transact)dlsym(lib, "AIBinder_transact");
        api.decStrong      = (fn_AIBinder_decStrong)dlsym(lib, "AIBinder_decStrong");
        api.writeInt32     = (fn_AParcel_writeInt32)dlsym(lib, "AParcel_writeInt32");
        api.readInt32      = (fn_AParcel_readInt32)dlsym(lib, "AParcel_readInt32");
        api.readBinder     = (fn_AParcel_readStrongBinder)dlsym(lib, "AParcel_readStrongBinder");
        api.readString     = (fn_AParcel_readString)dlsym(lib, "AParcel_readString");
        api.delParcel      = (fn_AParcel_delete)dlsym(lib, "AParcel_delete");

        if (api.checkService && api.defineClass && api.associateClass &&
            api.prepareTx && api.transact && api.decStrong &&
            api.writeInt32 && api.readInt32 && api.readBinder && api.delParcel) {
            binder_avail = 1;
            static AIBinder_Class *s_cls_svc = NULL;
            static AIBinder_Class *s_cls_sl  = NULL;
            if (!s_cls_svc) {
                s_cls_svc = api.defineClass("android.system.keystore2.IKeystoreService",
                                            hb_dummy_onCreate, hb_dummy_onDestroy, hb_dummy_onTransact);
            }
            if (!s_cls_sl) {
                s_cls_sl = api.defineClass("android.system.keystore2.IKeystoreSecurityLevel",
                                           hb_dummy_onCreate, hb_dummy_onDestroy, hb_dummy_onTransact);
            }
            AIBinder *svc = api.checkService("android.system.keystore2.IKeystoreService/default");
            if (svc && s_cls_svc && s_cls_sl) {
                svc_ok = 1;
                (void)api.associateClass(svc, s_cls_svc);
                binder_query_meta(&api, svc, &svc_ver, svc_hash, sizeof(svc_hash), &svc_ver_st, &svc_hash_st);

                int32_t tx2 = -1, exc2 = -1;
                AIBinder *sl_tee_1 = binder_get_security_level(&api, svc, 1 /*TEE*/, &tee_tx_st, &tee_exc);
                AIBinder *sl_tee_2 = binder_get_security_level(&api, svc, 1 /*TEE*/, &tx2, &exc2);
                if (sl_tee_1) {
                    tee_ok = 1;
                    (void)api.associateClass(sl_tee_1, s_cls_sl);
                    binder_query_meta(&api, sl_tee_1, &tee_ver, tee_hash, sizeof(tee_hash), &tee_ver_st, &tee_hash_st);
                    if (sl_tee_2) {
                        tee_singleton = (sl_tee_1 == sl_tee_2) ? 1 : 0;
                    }
                }
                if (sl_tee_2) api.decStrong(sl_tee_2);
                if (sl_tee_1) api.decStrong(sl_tee_1);

                AIBinder *sl_sb = binder_get_security_level(&api, svc, 2 /*STRONGBOX*/, &sb_tx_st, &sb_exc);
                if (sl_sb) {
                    sb_ok = 1;
                    (void)api.associateClass(sl_sb, s_cls_sl);
                    binder_query_meta(&api, sl_sb, &sb_ver, sb_hash, sizeof(sb_hash), &sb_ver_st, &sb_hash_st);
                    api.decStrong(sl_sb);
                }

                api.decStrong(svc);
            }
        }
        dlclose(lib);
    }

    uint32_t gpu_vendor = 0, gpu_dev_id = 0;
    int gpu_ok = 0;
    char gpu_name[128] = "";
    query_vulkan_gpu(&gpu_vendor, &gpu_dev_id, gpu_name, sizeof(gpu_name), &gpu_ok);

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
            svc_ver, svc_ver_st, svc_hash, svc_hash_st,
            tee_ok ? "true" : "false", tee_tx_st, tee_exc, tee_singleton,
            tee_ver, tee_ver_st, tee_hash, tee_hash_st,
            sb_ok ? "true" : "false", sb_tx_st, sb_exc,
            sb_ver, sb_ver_st, sb_hash, sb_hash_st,
            gpu_ok ? "true" : "false", gpu_vendor, gpu_dev_id, gpu_name);
    }
    return out;
}
