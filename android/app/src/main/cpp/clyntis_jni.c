#include <jni.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <android/log.h>

#include "clyntis.h"

#define LOG_TAG "ClyntisJNI"

static JavaVM *g_vm = NULL;
static pthread_key_t g_detach_key;
static jclass g_core_exception_class = NULL;
static jmethodID g_protect_method = NULL;

typedef struct HookContext {
    meta_handle handle;
    jobject protector_ref;
    struct HookContext *next;
} HookContext;

static pthread_mutex_t g_contexts_mutex = PTHREAD_MUTEX_INITIALIZER;
static HookContext *g_contexts_head = NULL;

static void detach_current_thread(void *arg) {
    (void)arg;
    if (g_vm != NULL) {
        (*g_vm)->DetachCurrentThread(g_vm);
    }
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_vm = vm;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK || env == NULL) {
        return JNI_ERR;
    }

    jclass local_exc = (*env)->FindClass(env, "org/clyntis/android/core/CoreException");
    if (local_exc == NULL) {
        return JNI_ERR;
    }
    g_core_exception_class = (jclass)(*env)->NewGlobalRef(env, local_exc);
    (*env)->DeleteLocalRef(env, local_exc);
    if (g_core_exception_class == NULL) {
        return JNI_ERR;
    }

    jclass protector_cls = (*env)->FindClass(env, "org/clyntis/android/core/VpnProtector");
    if (protector_cls == NULL) {
        return JNI_ERR;
    }
    g_protect_method = (*env)->GetMethodID(env, protector_cls, "protect", "(I)Z");
    (*env)->DeleteLocalRef(env, protector_cls);
    if (g_protect_method == NULL) {
        return JNI_ERR;
    }

    if (pthread_key_create(&g_detach_key, detach_current_thread) != 0) {
        return JNI_ERR;
    }

    return JNI_VERSION_1_6;
}

static int32_t protect_socket_trampoline(void *context, uint64_t socket_fd) {
    HookContext *ctx = (HookContext *)context;
    if (ctx == NULL || ctx->protector_ref == NULL || g_vm == NULL || g_protect_method == NULL) {
        return -1;
    }
    if (socket_fd > (uint64_t)INT_MAX) {
        return -1;
    }

    JNIEnv *env = NULL;
    jint status = (*g_vm)->GetEnv(g_vm, (void **)&env, JNI_VERSION_1_6);
    if (status == JNI_EDETACHED) {
        JavaVMAttachArgs args = {
            .version = JNI_VERSION_1_6,
            .name = "clyntis-protect",
            .group = NULL,
        };
        if ((*g_vm)->AttachCurrentThread(g_vm, &env, &args) != JNI_OK || env == NULL) {
            return -1;
        }
        pthread_setspecific(g_detach_key, (void *)1);
    } else if (status != JNI_OK || env == NULL) {
        return -1;
    }

    jboolean ok = (*env)->CallBooleanMethod(
        env,
        ctx->protector_ref,
        g_protect_method,
        (jint)socket_fd
    );
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return -1;
    }
    return ok == JNI_TRUE ? 0 : -1;
}

static void register_hook_context(HookContext *ctx) {
    pthread_mutex_lock(&g_contexts_mutex);
    ctx->next = g_contexts_head;
    g_contexts_head = ctx;
    pthread_mutex_unlock(&g_contexts_mutex);
}

static void free_hook_context_for_handle(JNIEnv *env, meta_handle handle) {
    HookContext *found = NULL;
    pthread_mutex_lock(&g_contexts_mutex);
    HookContext **cur = &g_contexts_head;
    while (*cur != NULL) {
        if ((*cur)->handle == handle) {
            found = *cur;
            *cur = found->next;
            break;
        }
        cur = &(*cur)->next;
    }
    pthread_mutex_unlock(&g_contexts_mutex);

    if (found != NULL) {
        if (found->protector_ref != NULL) {
            (*env)->DeleteGlobalRef(env, found->protector_ref);
        }
        free(found);
    }
}

static void throw_core_exception_message(JNIEnv *env, const char *message) {
    if ((*env)->ExceptionCheck(env)) {
        return;
    }
    const char *text = (message != NULL && message[0] != '\0') ? message : "Core operation failed.";
    if (g_core_exception_class != NULL) {
        (*env)->ThrowNew(env, g_core_exception_class, text);
    }
}

static void throw_last_meta_error(JNIEnv *env) {
    size_t len = 0;
    size_t cap = 4096;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (buf == NULL) {
        meta_discard_pending_output_v1();
        throw_core_exception_message(env, "Out of memory reading core error.");
        return;
    }

    int32_t rc = meta_error_v1(buf, cap, &len);
    if (rc == META_BUFFER_TOO_SMALL && len > 0 && len <= 1024 * 1024) {
        uint8_t *bigger = (uint8_t *)realloc(buf, len);
        if (bigger != NULL) {
            buf = bigger;
            cap = len;
            rc = meta_error_v1(buf, cap, &len);
        }
    }

    if (rc == META_OK && len > 0) {
        char *str = (char *)malloc(len + 1);
        if (str != NULL) {
            memcpy(str, buf, len);
            str[len] = '\0';
            throw_core_exception_message(env, str);
            free(str);
        } else {
            throw_core_exception_message(env, "Core operation failed.");
        }
    } else {
        meta_discard_pending_output_v1();
        throw_core_exception_message(env, "Core operation failed.");
    }
    free(buf);
}

static void check_meta_result(JNIEnv *env, int32_t rc) {
    if (rc != META_OK) {
        throw_last_meta_error(env);
    }
}

typedef int32_t (*ReadOpFn)(uint8_t *buf, size_t cap, size_t *out_len, void *user_ctx);

static jbyteArray read_caller_buffer(
    JNIEnv *env,
    size_t initial_capacity,
    size_t limit,
    ReadOpFn op,
    void *user_ctx
) {
    size_t cap = initial_capacity;
    uint8_t *buf = cap > 0 ? (uint8_t *)malloc(cap) : NULL;
    if (cap > 0 && buf == NULL) {
        throw_core_exception_message(env, "Out of memory allocating core buffer.");
        return NULL;
    }

    for (int attempt = 0; attempt < 3; ++attempt) {
        size_t out_len = 0;
        int32_t rc = op(buf, cap, &out_len, user_ctx);
        if (rc == META_OK) {
            if (out_len > INT_MAX) {
                free(buf);
                throw_core_exception_message(env, "Core output exceeds JNI limit.");
                return NULL;
            }
            jbyteArray result = (*env)->NewByteArray(env, (jsize)out_len);
            if (result != NULL && out_len > 0) {
                (*env)->SetByteArrayRegion(env, result, 0, (jsize)out_len, (const jbyte *)buf);
            }
            free(buf);
            return result;
        }

        if (rc == META_BUFFER_TOO_SMALL) {
            if (out_len == 0 || out_len > limit) {
                meta_discard_pending_output_v1();
                free(buf);
                throw_core_exception_message(env, "Cannot read core result.");
                return NULL;
            }
            uint8_t *next = (uint8_t *)realloc(buf, out_len);
            if (next == NULL) {
                meta_discard_pending_output_v1();
                free(buf);
                throw_core_exception_message(env, "Out of memory resizing core buffer.");
                return NULL;
            }
            buf = next;
            cap = out_len;
            continue;
        }

        free(buf);
        throw_last_meta_error(env);
        return NULL;
    }

    meta_discard_pending_output_v1();
    free(buf);
    throw_core_exception_message(env, "Core result changed too quickly; try again.");
    return NULL;
}

typedef struct {
    const uint8_t *ptr;
    size_t len;
    jbyte *pinned;
    jbyteArray array;
} JniByteView;

static int acquire_bytes(JNIEnv *env, jbyteArray arr, JniByteView *view) {
    view->ptr = NULL;
    view->len = 0;
    view->pinned = NULL;
    view->array = arr;
    if (arr == NULL) {
        return 1;
    }
    jsize len = (*env)->GetArrayLength(env, arr);
    if (len <= 0) {
        return 1;
    }
    jbyte *elems = (*env)->GetByteArrayElements(env, arr, NULL);
    if (elems == NULL) {
        throw_core_exception_message(env, "Failed to read byte array.");
        return 0;
    }
    view->ptr = (const uint8_t *)elems;
    view->len = (size_t)len;
    view->pinned = elems;
    return 1;
}

static void release_bytes(JNIEnv *env, JniByteView *view) {
    if (view->array != NULL && view->pinned != NULL) {
        (*env)->ReleaseByteArrayElements(env, view->array, view->pinned, JNI_ABORT);
    }
    view->ptr = NULL;
    view->len = 0;
    view->pinned = NULL;
    view->array = NULL;
}

typedef struct {
    meta_handle handle;
    uint64_t u64;
    uint32_t u32;
    JniByteView a;
    JniByteView b;
    JniByteView c;
} ReadCtx;

static int32_t op_snapshot(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_snapshot_v1(ctx->handle, buf, cap, out);
}

static int32_t op_status(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_status_v1(ctx->handle, buf, cap, out);
}

static int32_t op_traffic_details(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_traffic_details_v1(ctx->handle, ctx->a.ptr, ctx->a.len, buf, cap, out);
}

static int32_t op_test_route(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_test_route_v1(ctx->handle, ctx->a.ptr, ctx->a.len, buf, cap, out);
}

static int32_t op_dns_leak(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_dns_leak_v1(ctx->handle, ctx->u32, buf, cap, out);
}

static int32_t op_requests(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_requests_v1(ctx->handle, ctx->u64, ctx->u32, buf, cap, out);
}

static int32_t op_request_detail(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_request_detail_v1(ctx->handle, ctx->u64, buf, cap, out);
}

static int32_t op_export_requests(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_requests_export_v1(ctx->handle, ctx->u32, buf, cap, out);
}

static int32_t op_yaml_check(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_yaml_check_v1(ctx->a.ptr, ctx->a.len, buf, cap, out);
}

static int32_t op_rule_targets(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_custom_rule_targets_v1(ctx->a.ptr, ctx->a.len, buf, cap, out);
}

static int32_t op_apply_rules(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_custom_rules_apply_v1(
        ctx->a.ptr, ctx->a.len, ctx->b.ptr, ctx->b.len, buf, cap, out
    );
}

static int32_t op_apply_overrides(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_overrides_apply_v1(
        ctx->a.ptr, ctx->a.len, ctx->b.ptr, ctx->b.len, buf, cap, out
    );
}

static int32_t op_decrypt_config_v2(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_decrypt_config_v2(
        ctx->a.ptr, ctx->a.len,
        ctx->b.ptr, ctx->b.len,
        ctx->c.ptr, ctx->c.len,
        buf, cap, out
    );
}

static int32_t op_encrypt_config_v2(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_encrypt_config_v2(
        ctx->a.ptr, ctx->a.len,
        ctx->b.ptr, ctx->b.len,
        ctx->c.ptr, ctx->c.len,
        buf, cap, out
    );
}

static int32_t op_import_node_links(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_import_node_links_v1(
        ctx->a.ptr, ctx->a.len,
        ctx->b.ptr, ctx->b.len,
        ctx->c.ptr, ctx->c.len,
        buf, cap, out
    );
}

static int32_t op_import_tailscale(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_import_tailscale_node_v1(
        ctx->a.ptr, ctx->a.len, ctx->b.ptr, ctx->b.len, buf, cap, out
    );
}

static int32_t op_profile_nodes(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_profile_nodes_v1(ctx->a.ptr, ctx->a.len, buf, cap, out);
}

static int32_t op_profile_add_links(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_profile_add_links_v1(
        ctx->a.ptr, ctx->a.len,
        ctx->b.ptr, ctx->b.len,
        ctx->c.ptr, ctx->c.len,
        buf, cap, out
    );
}

static int32_t op_profile_add_tailscale(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_profile_add_tailscale_v1(
        ctx->a.ptr, ctx->a.len, ctx->b.ptr, ctx->b.len, buf, cap, out
    );
}

static int32_t op_export_node_links(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_export_node_links_v1(
        ctx->a.ptr, ctx->a.len, ctx->b.ptr, ctx->b.len, buf, cap, out
    );
}

static int32_t op_profile_update_nodes(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_profile_update_nodes_v1(
        ctx->a.ptr, ctx->a.len, ctx->b.ptr, ctx->b.len, buf, cap, out
    );
}

static int32_t op_cos_target(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_cos_target_v1(ctx->a.ptr, ctx->a.len, buf, cap, out);
}

static int32_t op_drain_logs(uint8_t *buf, size_t cap, size_t *out, void *p) {
    (void)p;
    return meta_drain_logs_v1(buf, cap, out);
}

static int32_t op_generate_mitm_ca(uint8_t *buf, size_t cap, size_t *out, void *p) {
    (void)p;
    return meta_mitm_generate_ca_v1(buf, cap, out);
}

static int32_t op_check_mitm_ca(uint8_t *buf, size_t cap, size_t *out, void *p) {
    ReadCtx *ctx = (ReadCtx *)p;
    return meta_mitm_check_ca_v1(ctx->a.ptr, ctx->a.len, buf, cap, out);
}

JNIEXPORT jint JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeAbiVersion(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return (jint)meta_abi_version_v1();
}

JNIEXPORT jlong JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeCreatePacketTunnel(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes,
    jbyteArray directory_bytes,
    jobject protector
) {
    (void)cls;
    if (protector == NULL) {
        throw_core_exception_message(env, "VPN socket protector is required.");
        return 0;
    }

    JniByteView cfg = {0}, dir = {0};
    if (!acquire_bytes(env, config_bytes, &cfg) || !acquire_bytes(env, directory_bytes, &dir)) {
        release_bytes(env, &cfg);
        release_bytes(env, &dir);
        return 0;
    }

    HookContext *ctx = (HookContext *)calloc(1, sizeof(HookContext));
    if (ctx == NULL) {
        release_bytes(env, &cfg);
        release_bytes(env, &dir);
        throw_core_exception_message(env, "Out of memory allocating hook context.");
        return 0;
    }
    ctx->protector_ref = (*env)->NewGlobalRef(env, protector);
    if (ctx->protector_ref == NULL) {
        free(ctx);
        release_bytes(env, &cfg);
        release_bytes(env, &dir);
        throw_core_exception_message(env, "Failed to retain VPN protector.");
        return 0;
    }

    meta_hooks_v1 hooks = {
        .size = (uint32_t)sizeof(meta_hooks_v1),
        .version = 1,
        .context = ctx,
        .protect_socket = protect_socket_trampoline,
        .packet_ready = NULL,
    };

    meta_handle handle = 0;
    int32_t rc = meta_create_packet_tunnel_v1(
        cfg.ptr, cfg.len,
        dir.ptr, dir.len,
        &hooks,
        &handle
    );
    release_bytes(env, &cfg);
    release_bytes(env, &dir);

    if (rc != META_OK) {
        (*env)->DeleteGlobalRef(env, ctx->protector_ref);
        free(ctx);
        throw_last_meta_error(env);
        return 0;
    }

    ctx->handle = handle;
    register_hook_context(ctx);
    return (jlong)handle;
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeSetTunFd(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jint fd
) {
    (void)cls;
    check_meta_result(env, meta_set_tun_fd_v1((meta_handle)handle, (int32_t)fd));
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeStart(
    JNIEnv *env,
    jclass cls,
    jlong handle
) {
    (void)cls;
    check_meta_result(env, meta_start_v1((meta_handle)handle));
}

JNIEXPORT jboolean JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeDestroyBounded(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jlong timeout_ms
) {
    (void)cls;
    meta_handle h = (meta_handle)handle;
    int32_t rc = meta_destroy_bounded_v1(h, (uint64_t)timeout_ms);
    if (rc == META_OK || rc == META_WOULD_BLOCK) {
        free_hook_context_for_handle(env, h);
        return rc == META_OK ? JNI_TRUE : JNI_FALSE;
    }
    throw_last_meta_error(env);
    return JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeNetworkChanged(
    JNIEnv *env,
    jclass cls,
    jlong handle
) {
    (void)cls;
    check_meta_result(env, meta_network_changed_v1((meta_handle)handle));
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeWake(
    JNIEnv *env,
    jclass cls,
    jlong handle
) {
    (void)cls;
    check_meta_result(env, meta_wake_v1((meta_handle)handle));
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeReportNetwork(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jbyteArray json_bytes,
    jboolean reconnect
) {
    (void)cls;
    JniByteView json = {0};
    if (!acquire_bytes(env, json_bytes, &json)) {
        return;
    }
    int32_t rc = meta_report_network_v1(
        (meta_handle)handle,
        json.ptr,
        json.len,
        reconnect == JNI_TRUE ? 1U : 0U
    );
    release_bytes(env, &json);
    check_meta_result(env, rc);
}

JNIEXPORT jboolean JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeConfigIpv6(
    JNIEnv *env,
    jclass cls,
    jlong handle
) {
    (void)cls;
    uint32_t enabled = 0;
    int32_t rc = meta_config_ipv6_v1((meta_handle)handle, &enabled);
    if (rc != META_OK) {
        throw_last_meta_error(env);
        return JNI_FALSE;
    }
    return enabled != 0 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeSnapshot(
    JNIEnv *env,
    jclass cls,
    jlong handle
) {
    (void)cls;
    ReadCtx ctx = {.handle = (meta_handle)handle};
    return read_caller_buffer(env, 64 * 1024, 1024 * 1024, op_snapshot, &ctx);
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeStatus(
    JNIEnv *env,
    jclass cls,
    jlong handle
) {
    (void)cls;
    ReadCtx ctx = {.handle = (meta_handle)handle};
    return read_caller_buffer(env, 512, 1024 * 1024, op_status, &ctx);
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeTrafficDetails(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jbyteArray host_bytes
) {
    (void)cls;
    ReadCtx ctx = {.handle = (meta_handle)handle};
    if (!acquire_bytes(env, host_bytes, &ctx.a)) {
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 64 * 1024, 2 * 1024 * 1024, op_traffic_details, &ctx);
    release_bytes(env, &ctx.a);
    return res;
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeUpdate(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jbyteArray json_bytes
) {
    (void)cls;
    JniByteView json = {0};
    if (!acquire_bytes(env, json_bytes, &json)) {
        return;
    }
    int32_t rc = meta_update_v1((meta_handle)handle, json.ptr, json.len);
    release_bytes(env, &json);
    check_meta_result(env, rc);
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeSelect(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jbyteArray group_bytes,
    jbyteArray node_bytes
) {
    (void)cls;
    JniByteView group = {0}, node = {0};
    if (!acquire_bytes(env, group_bytes, &group) || !acquire_bytes(env, node_bytes, &node)) {
        release_bytes(env, &group);
        release_bytes(env, &node);
        return;
    }
    int32_t rc = meta_select_v1((meta_handle)handle, group.ptr, group.len, node.ptr, node.len);
    release_bytes(env, &group);
    release_bytes(env, &node);
    check_meta_result(env, rc);
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeCloseConnection(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jbyteArray id_bytes
) {
    (void)cls;
    if (id_bytes == NULL) {
        check_meta_result(env, meta_close_connections_v1((meta_handle)handle));
        return;
    }
    JniByteView id = {0};
    if (!acquire_bytes(env, id_bytes, &id)) {
        return;
    }
    int32_t rc = meta_close_connection_v1((meta_handle)handle, id.ptr, id.len);
    release_bytes(env, &id);
    check_meta_result(env, rc);
}

JNIEXPORT jint JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeProbe(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jbyteArray name_bytes,
    jint timeout_ms
) {
    (void)cls;
    JniByteView name = {0};
    if (!acquire_bytes(env, name_bytes, &name)) {
        return 0;
    }
    uint32_t delay_ms = 0;
    int32_t rc = meta_probe_v1(
        (meta_handle)handle,
        name.ptr,
        name.len,
        (uint32_t)(timeout_ms < 0 ? 0 : timeout_ms),
        &delay_ms
    );
    release_bytes(env, &name);
    if (rc != META_OK) {
        throw_last_meta_error(env);
        return 0;
    }
    return (jint)delay_ms;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeTestRoute(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jbyteArray json_bytes
) {
    (void)cls;
    ReadCtx ctx = {.handle = (meta_handle)handle};
    if (!acquire_bytes(env, json_bytes, &ctx.a)) {
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 64 * 1024, 1024 * 1024, op_test_route, &ctx);
    release_bytes(env, &ctx.a);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeDnsLeak(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jboolean online
) {
    (void)cls;
    ReadCtx ctx = {.handle = (meta_handle)handle, .u32 = online == JNI_TRUE ? 1U : 0U};
    return read_caller_buffer(env, 64 * 1024, 1024 * 1024, op_dns_leak, &ctx);
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeRequests(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jlong after,
    jint limit
) {
    (void)cls;
    ReadCtx ctx = {
        .handle = (meta_handle)handle,
        .u64 = (uint64_t)after,
        .u32 = (uint32_t)(limit < 0 ? 0 : limit),
    };
    return read_caller_buffer(env, 64 * 1024, 4 * 1024 * 1024, op_requests, &ctx);
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeRequestDetail(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jlong id
) {
    (void)cls;
    ReadCtx ctx = {.handle = (meta_handle)handle, .u64 = (uint64_t)id};
    return read_caller_buffer(env, 64 * 1024, 4 * 1024 * 1024, op_request_detail, &ctx);
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeExportRequests(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jint format
) {
    (void)cls;
    ReadCtx ctx = {.handle = (meta_handle)handle, .u32 = (uint32_t)format};
    return read_caller_buffer(env, 64 * 1024, 16 * 1024 * 1024, op_export_requests, &ctx);
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeClearRequests(
    JNIEnv *env,
    jclass cls,
    jlong handle
) {
    (void)cls;
    check_meta_result(env, meta_clear_requests_v1((meta_handle)handle));
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeClearMitmBypass(
    JNIEnv *env,
    jclass cls,
    jlong handle
) {
    (void)cls;
    check_meta_result(env, meta_clear_mitm_bypass_v1((meta_handle)handle));
}

JNIEXPORT jlongArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeTunnelProgress(
    JNIEnv *env,
    jclass cls,
    jlong handle
) {
    (void)cls;
    meta_tunnel_progress_stats_v1 stats;
    memset(&stats, 0, sizeof(stats));
    int32_t rc = meta_tunnel_progress_v1((meta_handle)handle, &stats);
    if (rc != META_OK) {
        return NULL;
    }
    jlong vals[5] = {
        (jlong)stats.last_input_age_ms,
        (jlong)stats.last_output_age_ms,
        (jlong)stats.network_apply_age_ms,
        (jlong)stats.packet_turns,
        (jlong)stats.packet_phase,
    };
    jlongArray out = (*env)->NewLongArray(env, 5);
    if (out != NULL) {
        (*env)->SetLongArrayRegion(env, out, 0, 5, vals);
    }
    return out;
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeValidateConfig(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes
) {
    (void)cls;
    JniByteView cfg = {0};
    if (!acquire_bytes(env, config_bytes, &cfg)) {
        return;
    }
    int32_t rc = meta_validate_config_v1(cfg.ptr, cfg.len);
    release_bytes(env, &cfg);
    check_meta_result(env, rc);
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeYamlCheck(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, config_bytes, &ctx.a)) {
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 512, 1024 * 1024, op_yaml_check, &ctx);
    release_bytes(env, &ctx.a);
    return res;
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeValidateRule(
    JNIEnv *env,
    jclass cls,
    jbyteArray rule_bytes
) {
    (void)cls;
    JniByteView rule = {0};
    if (!acquire_bytes(env, rule_bytes, &rule)) {
        return;
    }
    int32_t rc = meta_custom_rule_validate_v1(rule.ptr, rule.len);
    release_bytes(env, &rule);
    check_meta_result(env, rc);
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeRuleTargets(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, config_bytes, &ctx.a)) {
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 64 * 1024, 1024 * 1024, op_rule_targets, &ctx);
    release_bytes(env, &ctx.a);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeApplyRules(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes,
    jbyteArray rules_json_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, config_bytes, &ctx.a) ||
        !acquire_bytes(env, rules_json_bytes, &ctx.b)) {
        release_bytes(env, &ctx.a);
        release_bytes(env, &ctx.b);
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 64 * 1024, 24 * 1024 * 1024, op_apply_rules, &ctx);
    release_bytes(env, &ctx.a);
    release_bytes(env, &ctx.b);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeApplyOverrides(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes,
    jbyteArray overrides_json_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, config_bytes, &ctx.a) ||
        !acquire_bytes(env, overrides_json_bytes, &ctx.b)) {
        release_bytes(env, &ctx.a);
        release_bytes(env, &ctx.b);
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 64 * 1024, 24 * 1024 * 1024, op_apply_overrides, &ctx);
    release_bytes(env, &ctx.a);
    release_bytes(env, &ctx.b);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeDecryptConfigV2(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes,
    jbyteArray password_bytes,
    jbyteArray network_yaml_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, config_bytes, &ctx.a) ||
        !acquire_bytes(env, password_bytes, &ctx.b) ||
        !acquire_bytes(env, network_yaml_bytes, &ctx.c)) {
        release_bytes(env, &ctx.a);
        release_bytes(env, &ctx.b);
        release_bytes(env, &ctx.c);
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 0, 16 * 1024 * 1024, op_decrypt_config_v2, &ctx);
    release_bytes(env, &ctx.a);
    release_bytes(env, &ctx.b);
    release_bytes(env, &ctx.c);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeEncryptConfigV2(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes,
    jbyteArray password_bytes,
    jbyteArray network_yaml_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, config_bytes, &ctx.a) ||
        !acquire_bytes(env, password_bytes, &ctx.b) ||
        !acquire_bytes(env, network_yaml_bytes, &ctx.c)) {
        release_bytes(env, &ctx.a);
        release_bytes(env, &ctx.b);
        release_bytes(env, &ctx.c);
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 0, 24 * 1024 * 1024, op_encrypt_config_v2, &ctx);
    release_bytes(env, &ctx.a);
    release_bytes(env, &ctx.b);
    release_bytes(env, &ctx.c);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeImportNodeLinks(
    JNIEnv *env,
    jclass cls,
    jbyteArray text_bytes,
    jbyteArray mode_bytes,
    jbyteArray password_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, text_bytes, &ctx.a) ||
        !acquire_bytes(env, mode_bytes, &ctx.b) ||
        !acquire_bytes(env, password_bytes, &ctx.c)) {
        release_bytes(env, &ctx.a);
        release_bytes(env, &ctx.b);
        release_bytes(env, &ctx.c);
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 64 * 1024, 24 * 1024 * 1024, op_import_node_links, &ctx);
    release_bytes(env, &ctx.a);
    release_bytes(env, &ctx.b);
    release_bytes(env, &ctx.c);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeImportTailscaleNode(
    JNIEnv *env,
    jclass cls,
    jbyteArray request_bytes,
    jbyteArray mode_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, request_bytes, &ctx.a) ||
        !acquire_bytes(env, mode_bytes, &ctx.b)) {
        release_bytes(env, &ctx.a);
        release_bytes(env, &ctx.b);
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 64 * 1024, 24 * 1024 * 1024, op_import_tailscale, &ctx);
    release_bytes(env, &ctx.a);
    release_bytes(env, &ctx.b);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeProfileNodes(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, config_bytes, &ctx.a)) {
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 8 * 1024, 24 * 1024 * 1024, op_profile_nodes, &ctx);
    release_bytes(env, &ctx.a);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeProfileAddLinks(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes,
    jbyteArray text_bytes,
    jbyteArray password_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, config_bytes, &ctx.a) ||
        !acquire_bytes(env, text_bytes, &ctx.b) ||
        !acquire_bytes(env, password_bytes, &ctx.c)) {
        release_bytes(env, &ctx.a);
        release_bytes(env, &ctx.b);
        release_bytes(env, &ctx.c);
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 64 * 1024, 24 * 1024 * 1024, op_profile_add_links, &ctx);
    release_bytes(env, &ctx.a);
    release_bytes(env, &ctx.b);
    release_bytes(env, &ctx.c);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeProfileAddTailscale(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes,
    jbyteArray request_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, config_bytes, &ctx.a) ||
        !acquire_bytes(env, request_bytes, &ctx.b)) {
        release_bytes(env, &ctx.a);
        release_bytes(env, &ctx.b);
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 64 * 1024, 24 * 1024 * 1024, op_profile_add_tailscale, &ctx);
    release_bytes(env, &ctx.a);
    release_bytes(env, &ctx.b);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeExportNodeLinks(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes,
    jbyteArray password_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, config_bytes, &ctx.a) ||
        !acquire_bytes(env, password_bytes, &ctx.b)) {
        release_bytes(env, &ctx.a);
        release_bytes(env, &ctx.b);
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 8 * 1024, 24 * 1024 * 1024, op_export_node_links, &ctx);
    release_bytes(env, &ctx.a);
    release_bytes(env, &ctx.b);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeProfileUpdateNodes(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes,
    jbyteArray request_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, config_bytes, &ctx.a) ||
        !acquire_bytes(env, request_bytes, &ctx.b)) {
        release_bytes(env, &ctx.a);
        release_bytes(env, &ctx.b);
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 64 * 1024, 24 * 1024 * 1024, op_profile_update_nodes, &ctx);
    release_bytes(env, &ctx.a);
    release_bytes(env, &ctx.b);
    return res;
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeCosTarget(
    JNIEnv *env,
    jclass cls,
    jbyteArray url_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, url_bytes, &ctx.a)) {
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 512, 1024 * 1024, op_cos_target, &ctx);
    release_bytes(env, &ctx.a);
    return res;
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeCosPut(
    JNIEnv *env,
    jclass cls,
    jbyteArray request_bytes,
    jbyteArray data_bytes
) {
    (void)cls;
    JniByteView req = {0}, data = {0};
    if (!acquire_bytes(env, request_bytes, &req) ||
        !acquire_bytes(env, data_bytes, &data)) {
        release_bytes(env, &req);
        release_bytes(env, &data);
        return;
    }
    int32_t rc = meta_cos_put_v1(req.ptr, req.len, data.ptr, data.len);
    release_bytes(env, &req);
    release_bytes(env, &data);
    check_meta_result(env, rc);
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeDrainLogs(JNIEnv *env, jclass cls) {
    (void)cls;
    return read_caller_buffer(env, 8 * 1024, 1024 * 1024, op_drain_logs, NULL);
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeGenerateMitmCa(JNIEnv *env, jclass cls) {
    (void)cls;
    return read_caller_buffer(env, 16 * 1024, 1024 * 1024, op_generate_mitm_ca, NULL);
}

JNIEXPORT jbyteArray JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeCheckMitmCa(
    JNIEnv *env,
    jclass cls,
    jbyteArray json_bytes
) {
    (void)cls;
    ReadCtx ctx = {0};
    if (!acquire_bytes(env, json_bytes, &ctx.a)) {
        return NULL;
    }
    jbyteArray res = read_caller_buffer(env, 16 * 1024, 1024 * 1024, op_check_mitm_ca, &ctx);
    release_bytes(env, &ctx.a);
    return res;
}

JNIEXPORT jint JNICALL
Java_org_clyntis_android_core_NativeBridge_nativeResourceState(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes,
    jbyteArray directory_bytes
) {
    (void)cls;
    JniByteView cfg = {0}, dir = {0};
    if (!acquire_bytes(env, config_bytes, &cfg) || !acquire_bytes(env, directory_bytes, &dir)) {
        release_bytes(env, &cfg);
        release_bytes(env, &dir);
        return 2;
    }
    uint32_t state = 2;
    int32_t rc = meta_resources_state_v1(cfg.ptr, cfg.len, dir.ptr, dir.len, &state);
    release_bytes(env, &cfg);
    release_bytes(env, &dir);
    if (rc != META_OK) {
        throw_last_meta_error(env);
        return 2;
    }
    return (jint)state;
}

JNIEXPORT void JNICALL
Java_org_clyntis_android_core_NativeBridge_nativePrefetchResources(
    JNIEnv *env,
    jclass cls,
    jbyteArray config_bytes,
    jbyteArray directory_bytes
) {
    (void)cls;
    JniByteView cfg = {0}, dir = {0};
    if (!acquire_bytes(env, config_bytes, &cfg) || !acquire_bytes(env, directory_bytes, &dir)) {
        release_bytes(env, &cfg);
        release_bytes(env, &dir);
        return;
    }
    int32_t rc = meta_prefetch_resources_v1(cfg.ptr, cfg.len, dir.ptr, dir.len);
    release_bytes(env, &cfg);
    release_bytes(env, &dir);
    check_meta_result(env, rc);
}
