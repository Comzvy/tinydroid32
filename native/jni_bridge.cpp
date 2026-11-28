#include "jni_bridge.h"

#include "cpu_thread.h"
#include "elf32_loader.h"
#include "guest_mem.h"

#include <android/log.h>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <vector>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "TinyDroid32", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "TinyDroid32", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "TinyDroid32", __VA_ARGS__)

namespace tinydroid32 {

// Forward declarations for HLE registration
void register_hle_libc();
void register_hle_gles();
void register_hle_opensles();
void register_hle_android();
void register_hle_zlib();

namespace {

JavaVM* g_host_vm = nullptr;
uint32_t g_guest_vm_va = 0;
uint32_t g_guest_vm_vtable = 0;
uint32_t g_guest_env_vtable = 0;

std::mutex g_jni_mutex;
struct ObjSlot {
    jobject ref = nullptr;
    uint32_t gen = 1;
    bool is_global = false;
};
std::vector<ObjSlot> g_obj_table = {{}}; // index 0 = null
std::vector<uint32_t> g_obj_free_slots;
thread_local std::vector<std::vector<uint32_t>> tl_local_frames;

inline uint32_t make_obj_handle(uint32_t idx, uint32_t gen) {
    return ((gen & 0xFFFu) << 20) | (idx & 0xFFFFFu);
}
inline uint32_t handle_idx(uint32_t h) { return h & 0xFFFFFu; }
inline uint32_t handle_gen(uint32_t h) { return (h >> 20) & 0xFFFu; }

uint32_t alloc_obj_handle(JNIEnv* env, jobject obj, bool is_global) {
    if (!obj || !env) return 0;
    jobject g = env->NewGlobalRef(obj);
    if (!g) return 0;
    uint32_t h = 0;
    {
        std::lock_guard<std::mutex> lock(g_jni_mutex);
        uint32_t idx = 0;
        if (!g_obj_free_slots.empty()) {
            idx = g_obj_free_slots.back();
            g_obj_free_slots.pop_back();
        } else {
            idx = static_cast<uint32_t>(g_obj_table.size());
            if (idx >= 0xFFFFFu) {
                // Table exhausted
                idx = 0;
            } else {
                g_obj_table.push_back({});
            }
        }
        if (idx != 0) {
            ObjSlot& slot = g_obj_table[idx];
            slot.ref = g;
            slot.is_global = is_global;
            h = make_obj_handle(idx, slot.gen);
        }
    }
    if (h == 0) {
        env->DeleteGlobalRef(g);
        return 0;
    }
    if (!is_global && !tl_local_frames.empty()) {
        tl_local_frames.back().push_back(h);
    }
    return h;
}

void release_obj_handle(JNIEnv* env, uint32_t h, bool only_if_local = false) {
    if (!h) return;
    uint32_t idx = handle_idx(h);
    uint32_t gen = handle_gen(h);
    jobject ref = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_jni_mutex);
        if (idx > 0 && idx < g_obj_table.size()) {
            ObjSlot& slot = g_obj_table[idx];
            if (slot.gen == gen && slot.ref != nullptr) {
                if (only_if_local && slot.is_global) return;
                ref = slot.ref;
                slot.ref = nullptr;
                slot.is_global = false;
                slot.gen = (slot.gen % 4095u) + 1u;
                g_obj_free_slots.push_back(idx);
            }
        }
    }
    if (ref && env) {
        env->DeleteGlobalRef(ref);
    }
}

struct MethodEntry {
    jmethodID mid;
    std::string sig;
};
std::vector<MethodEntry> g_mid_table = {{nullptr, ""}};
std::vector<jfieldID> g_fid_table = {nullptr};
struct PinEntry {
    void* host_ptr = nullptr;
    size_t elem_sz = 1;
};
std::unordered_map<uint32_t, PinEntry> g_pin_map; // guest_buf -> {host_ptr, elem_sz}

thread_local JNIEnv* tl_host_env = nullptr;
thread_local uint32_t tl_guest_env_va = 0;

inline JNIEnv* get_host_env(GuestThread&) {
    return get_current_host_jnienv();
}

} // namespace

JNIEnv* get_current_host_jnienv() {
    if (tl_host_env) return tl_host_env;
    if (g_host_vm) {
        JNIEnv* env = nullptr;
        if (g_host_vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) == JNI_OK && env) {
            tl_host_env = env;
            return env;
        }
        if (g_host_vm->AttachCurrentThread(&env, nullptr) == JNI_OK && env) {
            tl_host_env = env;
            return env;
        }
    }
    return nullptr;
}

namespace {

inline uint32_t wrap_mid(jmethodID mid, const char* sig) {
    if (!mid) return 0;
    std::lock_guard<std::mutex> lock(g_jni_mutex);
    uint32_t id = static_cast<uint32_t>(g_mid_table.size());
    g_mid_table.push_back({mid, sig ? sig : "()V"});
    return id;
}

inline bool unwrap_mid(uint32_t id, MethodEntry& out) {
    if (!id) return false;
    std::lock_guard<std::mutex> lock(g_jni_mutex);
    if (id < g_mid_table.size()) {
        out = g_mid_table[id];
        return true;
    }
    return false;
}

inline uint32_t wrap_fid(jfieldID fid) {
    if (!fid) return 0;
    std::lock_guard<std::mutex> lock(g_jni_mutex);
    uint32_t id = static_cast<uint32_t>(g_fid_table.size());
    g_fid_table.push_back(fid);
    return id;
}

inline jfieldID unwrap_fid(uint32_t id) {
    if (!id) return nullptr;
    std::lock_guard<std::mutex> lock(g_jni_mutex);
    return (id < g_fid_table.size()) ? g_fid_table[id] : nullptr;
}

// Parse ARM32 AAPCS varargs / va_list / jvalue* into host std::vector<jvalue>
enum class CallMode { Varargs, VaList, Array };

std::vector<jvalue> unbox_jni_args(JNIEnv* env, GuestThread& t, const std::string& sig,
                                   uint32_t reg_start, uint32_t va_or_arr, CallMode mode) {
    std::vector<jvalue> out;
    const char* p = sig.c_str();
    if (*p == '(') ++p;

    uint32_t ridx = reg_start;
    uint32_t sp_va = (mode == CallMode::VaList) ? va_or_arr : t.get_sp();
    uint32_t arr_va = va_or_arr;

    auto next_u32 = [&]() -> uint32_t {
        if (mode == CallMode::Varargs && ridx < 4) return t.get_reg(ridx++);
        uint32_t v = guest_read<uint32_t>(sp_va);
        sp_va += 4;
        return v;
    };
    auto next_u64 = [&]() -> uint64_t {
        if (mode == CallMode::Varargs && ridx < 4) {
            if (ridx & 1u) ++ridx;
            if (ridx <= 2) {
                uint64_t lo = t.get_reg(ridx++);
                uint64_t hi = t.get_reg(ridx++);
                return lo | (hi << 32);
            }
            ridx = 4;
        }
        if (sp_va & 7u) sp_va += 4;
        uint64_t v = guest_read<uint64_t>(sp_va);
        sp_va += 8;
        return v;
    };

    while (*p && *p != ')') {
        jvalue jv{};
        char c = *p++;
        if (c == 'L' || c == '[') {
            if (c == '[') {
                while (*p == '[') ++p;
                if (*p == 'L') { while (*p && *p != ';') ++p; if (*p == ';') ++p; }
                else if (*p) ++p;
            } else {
                while (*p && *p != ';') ++p;
                if (*p == ';') ++p;
            }
            uint32_t h = (mode == CallMode::Array) ? guest_read<uint32_t>(arr_va) : next_u32();
            if (mode == CallMode::Array) arr_va += 8;
            jv.l = unwrap_jobject(h);
        } else if (c == 'J') {
            jv.j = static_cast<jlong>((mode == CallMode::Array) ? guest_read<uint64_t>(arr_va) : next_u64());
            if (mode == CallMode::Array) arr_va += 8;
        } else if (c == 'D') {
            uint64_t bits = (mode == CallMode::Array) ? guest_read<uint64_t>(arr_va) : next_u64();
            std::memcpy(&jv.d, &bits, 8);
            if (mode == CallMode::Array) arr_va += 8;
        } else if (c == 'F') {
            if (mode == CallMode::Array) {
                uint32_t bits = guest_read<uint32_t>(arr_va);
                std::memcpy(&jv.f, &bits, 4);
                arr_va += 8;
            } else {
                // C/C++ variadic promotion: float is promoted to 64-bit double (8-byte aligned on ARM32 AAPCS)
                uint64_t dbits = next_u64();
                double d = 0.0;
                std::memcpy(&d, &dbits, 8);
                jv.f = static_cast<jfloat>(d);
            }
        } else {
            uint32_t v = (mode == CallMode::Array) ? guest_read<uint32_t>(arr_va) : next_u32();
            if (mode == CallMode::Array) arr_va += 8;
            if (c == 'Z') jv.z = static_cast<jboolean>(v & 0xFFu);
            else if (c == 'B') jv.b = static_cast<jbyte>(v & 0xFFu);
            else if (c == 'C') jv.c = static_cast<jchar>(v & 0xFFFFu);
            else if (c == 'S') jv.s = static_cast<jshort>(v & 0xFFFFu);
            else jv.i = static_cast<jint>(v);
        }
        out.push_back(jv);
    }
    (void)env;
    return out;
}

// ---------- JavaVM methods ----------
void jni_vm_DestroyJavaVM(GuestThread& t) { t.ret_s32(JNI_OK); }
void jni_vm_AttachCurrentThread(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    if (!env) { t.ret_s32(JNI_ERR); return; }
    if (t.get_reg(1)) guest_write<uint32_t>(t.get_reg(1), wrap_host_jnienv(env));
    t.ret_s32(JNI_OK);
}
void jni_vm_DetachCurrentThread(GuestThread& t) { t.ret_s32(JNI_OK); }
void jni_vm_GetEnv(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    if (!env) {
        if (t.get_reg(1)) guest_write<uint32_t>(t.get_reg(1), 0);
        t.ret_s32(JNI_EDETACHED);
        return;
    }
    if (t.get_reg(1)) guest_write<uint32_t>(t.get_reg(1), wrap_host_jnienv(env));
    t.ret_s32(JNI_OK);
}

// ---------- JNIEnv methods ----------
void jni_GetVersion(GuestThread& t) { t.ret_s32(JNI_VERSION_1_6); }
void jni_FindClass(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    const char* name = guest_str(t.get_reg(1));
    jclass cls = (env && name) ? env->FindClass(name) : nullptr;
    uint32_t h = wrap_jobject(env, cls);
    if (cls) env->DeleteLocalRef(cls);
    t.ret_u32(h);
}
void jni_GetSuperclass(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jclass sub = static_cast<jclass>(unwrap_jobject(t.get_reg(1)));
    jclass sup = (env && sub) ? env->GetSuperclass(sub) : nullptr;
    uint32_t h = wrap_jobject(env, sup);
    if (sup) env->DeleteLocalRef(sup);
    t.ret_u32(h);
}
void jni_IsAssignableFrom(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    t.ret_u32(env ? env->IsAssignableFrom(static_cast<jclass>(unwrap_jobject(t.get_reg(1))),
                                          static_cast<jclass>(unwrap_jobject(t.get_reg(2)))) : 0);
}
void jni_Throw(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    t.ret_s32(env ? env->Throw(static_cast<jthrowable>(unwrap_jobject(t.get_reg(1)))) : -1);
}
void jni_ThrowNew(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    t.ret_s32(env ? env->ThrowNew(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), guest_str(t.get_reg(2))) : -1);
}
void jni_ExceptionOccurred(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jthrowable ex = env ? env->ExceptionOccurred() : nullptr;
    uint32_t h = wrap_jobject(env, ex);
    if (ex) env->DeleteLocalRef(ex);
    t.ret_u32(h);
}
void jni_ExceptionDescribe(GuestThread& t) { if (auto* e = get_host_env(t)) e->ExceptionDescribe(); }
void jni_ExceptionClear(GuestThread& t) { if (auto* e = get_host_env(t)) e->ExceptionClear(); }
void jni_ExceptionCheck(GuestThread& t) {
    auto* e = get_host_env(t);
    t.ret_u32(e ? e->ExceptionCheck() : 0);
}
void jni_FatalError(GuestThread& t) { LOGE("JNI FatalError: %s", guest_str(t.get_reg(1))); t.Halt(); }
void jni_PushLocalFrame(GuestThread& t) {
    push_jni_local_frame();
    t.ret_s32(0);
}
void jni_PopLocalFrame(GuestThread& t) {
    uint32_t res = t.get_reg(1);
    pop_jni_local_frame(get_host_env(t), res);
    t.ret_u32(res);
}
void jni_EnsureLocalCapacity(GuestThread& t) { t.ret_s32(0); }
void jni_NewGlobalRef(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jobject obj = unwrap_jobject(t.get_reg(1));
    t.ret_u32(wrap_jobject_global(env, obj));
}
void jni_DeleteGlobalRef(GuestThread& t) {
    release_obj_handle(get_host_env(t), t.get_reg(1), false);
}
void jni_DeleteLocalRef(GuestThread& t) {
    release_obj_handle(get_host_env(t), t.get_reg(1), true);
}
void jni_NewLocalRef(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jobject obj = unwrap_jobject(t.get_reg(1));
    t.ret_u32(wrap_jobject(env, obj));
}
void jni_IsSameObject(GuestThread& t) {
    auto* e = get_host_env(t);
    t.ret_u32(e ? e->IsSameObject(unwrap_jobject(t.get_reg(1)), unwrap_jobject(t.get_reg(2))) : 0);
}
void jni_AllocObject(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jobject o = env ? env->AllocObject(static_cast<jclass>(unwrap_jobject(t.get_reg(1)))) : nullptr;
    uint32_t h = wrap_jobject(env, o);
    if (o) env->DeleteLocalRef(o);
    t.ret_u32(h);
}
void jni_GetObjectClass(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jobject o = unwrap_jobject(t.get_reg(1));
    jclass c = (env && o) ? env->GetObjectClass(o) : nullptr;
    uint32_t h = wrap_jobject(env, c);
    if (c) env->DeleteLocalRef(c);
    t.ret_u32(h);
}
void jni_IsInstanceOf(GuestThread& t) {
    auto* e = get_host_env(t);
    t.ret_u32(e ? e->IsInstanceOf(unwrap_jobject(t.get_reg(1)), static_cast<jclass>(unwrap_jobject(t.get_reg(2)))) : 0);
}
void jni_GetMethodID(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    const char* name = guest_str(t.get_reg(2));
    const char* sig = guest_str(t.get_reg(3));
    jmethodID mid = (env && name && sig) ? env->GetMethodID(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), name, sig) : nullptr;
    t.ret_u32(wrap_mid(mid, sig));
}
void jni_GetStaticMethodID(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    const char* name = guest_str(t.get_reg(2));
    const char* sig = guest_str(t.get_reg(3));
    jmethodID mid = (env && name && sig) ? env->GetStaticMethodID(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), name, sig) : nullptr;
    t.ret_u32(wrap_mid(mid, sig));
}
void jni_GetFieldID(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    t.ret_u32(wrap_fid(env ? env->GetFieldID(static_cast<jclass>(unwrap_jobject(t.get_reg(1))),
                                             guest_str(t.get_reg(2)), guest_str(t.get_reg(3))) : nullptr));
}
void jni_GetStaticFieldID(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    t.ret_u32(wrap_fid(env ? env->GetStaticFieldID(static_cast<jclass>(unwrap_jobject(t.get_reg(1))),
                                                   guest_str(t.get_reg(2)), guest_str(t.get_reg(3))) : nullptr));
}

// Call*Method / CallStatic*Method / NewObject helpers
template <bool IsStatic, CallMode Mode>
static std::vector<jvalue> prep_call(JNIEnv* env, GuestThread& t, const MethodEntry& me) {
    uint32_t va_or_arr = (Mode == CallMode::Varargs) ? 0 : t.get_reg(3);
    return unbox_jni_args(env, t, me.sig, 3, va_or_arr, Mode);
}

void jni_NewObject(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    MethodEntry me;
    if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_u32(0); return; }
    auto args = prep_call<false, CallMode::Varargs>(env, t, me);
    jobject o = env->NewObjectA(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), me.mid, args.data());
    uint32_t h = wrap_jobject(env, o);
    if (o) env->DeleteLocalRef(o);
    t.ret_u32(h);
}
void jni_NewObjectV(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    MethodEntry me;
    if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_u32(0); return; }
    auto args = prep_call<false, CallMode::VaList>(env, t, me);
    jobject o = env->NewObjectA(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), me.mid, args.data());
    uint32_t h = wrap_jobject(env, o);
    if (o) env->DeleteLocalRef(o);
    t.ret_u32(h);
}
void jni_NewObjectA(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    MethodEntry me;
    if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_u32(0); return; }
    auto args = prep_call<false, CallMode::Array>(env, t, me);
    jobject o = env->NewObjectA(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), me.mid, args.data());
    uint32_t h = wrap_jobject(env, o);
    if (o) env->DeleteLocalRef(o);
    t.ret_u32(h);
}

#define DEF_CALL_METHODS(Kind, Mode, Tag) \
    void jni_CallObjectMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_u32(0); return; } \
        auto args = prep_call<false, Mode>(env, t, me); \
        jobject o = env->CallObjectMethodA(unwrap_jobject(t.get_reg(1)), me.mid, args.data()); \
        uint32_t h = wrap_jobject(env, o); if (o) env->DeleteLocalRef(o); t.ret_u32(h); \
    } \
    void jni_CallBooleanMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_u32(0); return; } \
        auto args = prep_call<false, Mode>(env, t, me); \
        t.ret_u32(env->CallBooleanMethodA(unwrap_jobject(t.get_reg(1)), me.mid, args.data())); \
    } \
    void jni_CallByteMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_s32(0); return; } \
        auto args = prep_call<false, Mode>(env, t, me); \
        t.ret_s32(env->CallByteMethodA(unwrap_jobject(t.get_reg(1)), me.mid, args.data())); \
    } \
    void jni_CallCharMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_u32(0); return; } \
        auto args = prep_call<false, Mode>(env, t, me); \
        t.ret_u32(env->CallCharMethodA(unwrap_jobject(t.get_reg(1)), me.mid, args.data())); \
    } \
    void jni_CallShortMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_s32(0); return; } \
        auto args = prep_call<false, Mode>(env, t, me); \
        t.ret_s32(env->CallShortMethodA(unwrap_jobject(t.get_reg(1)), me.mid, args.data())); \
    } \
    void jni_CallIntMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_s32(0); return; } \
        auto args = prep_call<false, Mode>(env, t, me); \
        t.ret_s32(env->CallIntMethodA(unwrap_jobject(t.get_reg(1)), me.mid, args.data())); \
    } \
    void jni_CallLongMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_u64(0); return; } \
        auto args = prep_call<false, Mode>(env, t, me); \
        t.ret_u64(static_cast<uint64_t>(env->CallLongMethodA(unwrap_jobject(t.get_reg(1)), me.mid, args.data()))); \
    } \
    void jni_CallFloatMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_f32(0); return; } \
        auto args = prep_call<false, Mode>(env, t, me); \
        t.ret_f32(env->CallFloatMethodA(unwrap_jobject(t.get_reg(1)), me.mid, args.data())); \
    } \
    void jni_CallDoubleMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_f64(0); return; } \
        auto args = prep_call<false, Mode>(env, t, me); \
        t.ret_f64(env->CallDoubleMethodA(unwrap_jobject(t.get_reg(1)), me.mid, args.data())); \
    } \
    void jni_CallVoidMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) return; \
        auto args = prep_call<false, Mode>(env, t, me); \
        env->CallVoidMethodA(unwrap_jobject(t.get_reg(1)), me.mid, args.data()); \
    } \
    void jni_CallStaticObjectMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_u32(0); return; } \
        auto args = prep_call<true, Mode>(env, t, me); \
        jobject o = env->CallStaticObjectMethodA(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), me.mid, args.data()); \
        uint32_t h = wrap_jobject(env, o); if (o) env->DeleteLocalRef(o); t.ret_u32(h); \
    } \
    void jni_CallStaticBooleanMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_u32(0); return; } \
        auto args = prep_call<true, Mode>(env, t, me); \
        t.ret_u32(env->CallStaticBooleanMethodA(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), me.mid, args.data())); \
    } \
    void jni_CallStaticByteMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_s32(0); return; } \
        auto args = prep_call<true, Mode>(env, t, me); \
        t.ret_s32(env->CallStaticByteMethodA(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), me.mid, args.data())); \
    } \
    void jni_CallStaticCharMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_u32(0); return; } \
        auto args = prep_call<true, Mode>(env, t, me); \
        t.ret_u32(env->CallStaticCharMethodA(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), me.mid, args.data())); \
    } \
    void jni_CallStaticShortMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_s32(0); return; } \
        auto args = prep_call<true, Mode>(env, t, me); \
        t.ret_s32(env->CallStaticShortMethodA(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), me.mid, args.data())); \
    } \
    void jni_CallStaticIntMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_s32(0); return; } \
        auto args = prep_call<true, Mode>(env, t, me); \
        t.ret_s32(env->CallStaticIntMethodA(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), me.mid, args.data())); \
    } \
    void jni_CallStaticLongMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_u64(0); return; } \
        auto args = prep_call<true, Mode>(env, t, me); \
        t.ret_u64(static_cast<uint64_t>(env->CallStaticLongMethodA(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), me.mid, args.data()))); \
    } \
    void jni_CallStaticFloatMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_f32(0); return; } \
        auto args = prep_call<true, Mode>(env, t, me); \
        t.ret_f32(env->CallStaticFloatMethodA(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), me.mid, args.data())); \
    } \
    void jni_CallStaticDoubleMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) { t.ret_f64(0); return; } \
        auto args = prep_call<true, Mode>(env, t, me); \
        t.ret_f64(env->CallStaticDoubleMethodA(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), me.mid, args.data())); \
    } \
    void jni_CallStaticVoidMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(2), me)) return; \
        auto args = prep_call<true, Mode>(env, t, me); \
        env->CallStaticVoidMethodA(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), me.mid, args.data()); \
    }

DEF_CALL_METHODS(0, CallMode::Varargs, )
DEF_CALL_METHODS(0, CallMode::VaList, V)
DEF_CALL_METHODS(0, CallMode::Array, A)

// CallNonvirtual*Method* (r0=env, r1=obj, r2=cls, r3=mid, [sp]=va_list/jvalue* or varargs)
#define DEF_CALL_NONVIRTUAL(Tag, Mode) \
    void jni_CallNonvirtualObjectMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(3), me)) { t.ret_u32(0); return; } \
        uint32_t arg4 = (Mode == CallMode::Varargs) ? 0 : guest_read<uint32_t>(t.get_sp()); \
        auto args = unbox_jni_args(env, t, me.sig, 4, arg4, Mode); \
        jobject o = env->CallNonvirtualObjectMethodA(unwrap_jobject(t.get_reg(1)), static_cast<jclass>(unwrap_jobject(t.get_reg(2))), me.mid, args.data()); \
        uint32_t h = wrap_jobject(env, o); if (o) env->DeleteLocalRef(o); t.ret_u32(h); \
    } \
    void jni_CallNonvirtualBooleanMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(3), me)) { t.ret_u32(0); return; } \
        uint32_t arg4 = (Mode == CallMode::Varargs) ? 0 : guest_read<uint32_t>(t.get_sp()); \
        auto args = unbox_jni_args(env, t, me.sig, 4, arg4, Mode); \
        t.ret_u32(env->CallNonvirtualBooleanMethodA(unwrap_jobject(t.get_reg(1)), static_cast<jclass>(unwrap_jobject(t.get_reg(2))), me.mid, args.data())); \
    } \
    void jni_CallNonvirtualIntMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(3), me)) { t.ret_s32(0); return; } \
        uint32_t arg4 = (Mode == CallMode::Varargs) ? 0 : guest_read<uint32_t>(t.get_sp()); \
        auto args = unbox_jni_args(env, t, me.sig, 4, arg4, Mode); \
        t.ret_s32(env->CallNonvirtualIntMethodA(unwrap_jobject(t.get_reg(1)), static_cast<jclass>(unwrap_jobject(t.get_reg(2))), me.mid, args.data())); \
    } \
    void jni_CallNonvirtualLongMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(3), me)) { t.ret_u64(0); return; } \
        uint32_t arg4 = (Mode == CallMode::Varargs) ? 0 : guest_read<uint32_t>(t.get_sp()); \
        auto args = unbox_jni_args(env, t, me.sig, 4, arg4, Mode); \
        t.ret_u64(static_cast<uint64_t>(env->CallNonvirtualLongMethodA(unwrap_jobject(t.get_reg(1)), static_cast<jclass>(unwrap_jobject(t.get_reg(2))), me.mid, args.data()))); \
    } \
    void jni_CallNonvirtualFloatMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(3), me)) { t.ret_f32(0); return; } \
        uint32_t arg4 = (Mode == CallMode::Varargs) ? 0 : guest_read<uint32_t>(t.get_sp()); \
        auto args = unbox_jni_args(env, t, me.sig, 4, arg4, Mode); \
        t.ret_f32(env->CallNonvirtualFloatMethodA(unwrap_jobject(t.get_reg(1)), static_cast<jclass>(unwrap_jobject(t.get_reg(2))), me.mid, args.data())); \
    } \
    void jni_CallNonvirtualVoidMethod##Tag(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); MethodEntry me; \
        if (!env || !unwrap_mid(t.get_reg(3), me)) return; \
        uint32_t arg4 = (Mode == CallMode::Varargs) ? 0 : guest_read<uint32_t>(t.get_sp()); \
        auto args = unbox_jni_args(env, t, me.sig, 4, arg4, Mode); \
        env->CallNonvirtualVoidMethodA(unwrap_jobject(t.get_reg(1)), static_cast<jclass>(unwrap_jobject(t.get_reg(2))), me.mid, args.data()); \
    }

DEF_CALL_NONVIRTUAL(, CallMode::Varargs)
DEF_CALL_NONVIRTUAL(V, CallMode::VaList)
DEF_CALL_NONVIRTUAL(A, CallMode::Array)

// Fields
void jni_GetObjectField(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jobject o = env ? env->GetObjectField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2))) : nullptr;
    uint32_t h = wrap_jobject(env, o); if (o) env->DeleteLocalRef(o); t.ret_u32(h);
}
void jni_GetBooleanField(GuestThread& t) { auto* e = get_host_env(t); t.ret_u32(e ? e->GetBooleanField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2))) : 0); }
void jni_GetByteField(GuestThread& t) { auto* e = get_host_env(t); t.ret_s32(e ? e->GetByteField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2))) : 0); }
void jni_GetCharField(GuestThread& t) { auto* e = get_host_env(t); t.ret_u32(e ? e->GetCharField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2))) : 0); }
void jni_GetShortField(GuestThread& t) { auto* e = get_host_env(t); t.ret_s32(e ? e->GetShortField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2))) : 0); }
void jni_GetIntField(GuestThread& t) { auto* e = get_host_env(t); t.ret_s32(e ? e->GetIntField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2))) : 0); }
void jni_GetLongField(GuestThread& t) { auto* e = get_host_env(t); t.ret_u64(e ? static_cast<uint64_t>(e->GetLongField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2)))) : 0); }
void jni_GetFloatField(GuestThread& t) { auto* e = get_host_env(t); t.ret_f32(e ? e->GetFloatField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2))) : 0); }
void jni_GetDoubleField(GuestThread& t) { auto* e = get_host_env(t); t.ret_f64(e ? e->GetDoubleField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2))) : 0); }

void jni_SetObjectField(GuestThread& t) { if (auto* e = get_host_env(t)) e->SetObjectField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2)), unwrap_jobject(t.get_reg(3))); }
void jni_SetBooleanField(GuestThread& t) { if (auto* e = get_host_env(t)) e->SetBooleanField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2)), static_cast<jboolean>(t.get_reg(3))); }
void jni_SetByteField(GuestThread& t) { if (auto* e = get_host_env(t)) e->SetByteField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2)), static_cast<jbyte>(t.get_reg(3))); }
void jni_SetCharField(GuestThread& t) { if (auto* e = get_host_env(t)) e->SetCharField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2)), static_cast<jchar>(t.get_reg(3))); }
void jni_SetShortField(GuestThread& t) { if (auto* e = get_host_env(t)) e->SetShortField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2)), static_cast<jshort>(t.get_reg(3))); }
void jni_SetIntField(GuestThread& t) { if (auto* e = get_host_env(t)) e->SetIntField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2)), static_cast<jint>(t.get_reg(3))); }
void jni_SetLongField(GuestThread& t) {
    if (auto* e = get_host_env(t)) {
        uint64_t v = guest_read<uint64_t>(t.get_sp()); // r0=env, r1=obj, r2=fid, r3=pad, [sp]=jlong
        e->SetLongField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2)), static_cast<jlong>(v));
    }
}
void jni_SetFloatField(GuestThread& t) {
    if (auto* e = get_host_env(t)) {
        float f; uint32_t u = t.get_reg(3); std::memcpy(&f, &u, 4);
        e->SetFloatField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2)), f);
    }
}
void jni_SetDoubleField(GuestThread& t) {
    if (auto* e = get_host_env(t)) {
        double d = guest_read<double>(t.get_sp());
        e->SetDoubleField(unwrap_jobject(t.get_reg(1)), unwrap_fid(t.get_reg(2)), d);
    }
}

void jni_GetStaticObjectField(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jobject o = env ? env->GetStaticObjectField(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), unwrap_fid(t.get_reg(2))) : nullptr;
    uint32_t h = wrap_jobject(env, o); if (o) env->DeleteLocalRef(o); t.ret_u32(h);
}
void jni_GetStaticBooleanField(GuestThread& t) { auto* e = get_host_env(t); t.ret_u32(e ? e->GetStaticBooleanField(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), unwrap_fid(t.get_reg(2))) : 0); }
void jni_GetStaticByteField(GuestThread& t) { auto* e = get_host_env(t); t.ret_s32(e ? e->GetStaticByteField(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), unwrap_fid(t.get_reg(2))) : 0); }
void jni_GetStaticCharField(GuestThread& t) { auto* e = get_host_env(t); t.ret_u32(e ? e->GetStaticCharField(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), unwrap_fid(t.get_reg(2))) : 0); }
void jni_GetStaticShortField(GuestThread& t) { auto* e = get_host_env(t); t.ret_s32(e ? e->GetStaticShortField(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), unwrap_fid(t.get_reg(2))) : 0); }
void jni_GetStaticIntField(GuestThread& t) { auto* e = get_host_env(t); t.ret_s32(e ? e->GetStaticIntField(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), unwrap_fid(t.get_reg(2))) : 0); }
void jni_GetStaticLongField(GuestThread& t) { auto* e = get_host_env(t); t.ret_u64(e ? static_cast<uint64_t>(e->GetStaticLongField(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), unwrap_fid(t.get_reg(2)))) : 0); }
void jni_GetStaticFloatField(GuestThread& t) { auto* e = get_host_env(t); t.ret_f32(e ? e->GetStaticFloatField(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), unwrap_fid(t.get_reg(2))) : 0); }
void jni_GetStaticDoubleField(GuestThread& t) { auto* e = get_host_env(t); t.ret_f64(e ? e->GetStaticDoubleField(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), unwrap_fid(t.get_reg(2))) : 0); }

void jni_SetStaticObjectField(GuestThread& t) { if (auto* e = get_host_env(t)) e->SetStaticObjectField(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), unwrap_fid(t.get_reg(2)), unwrap_jobject(t.get_reg(3))); }
void jni_SetStaticIntField(GuestThread& t) { if (auto* e = get_host_env(t)) e->SetStaticIntField(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), unwrap_fid(t.get_reg(2)), static_cast<jint>(t.get_reg(3))); }
void jni_SetStaticBooleanField(GuestThread& t) { if (auto* e = get_host_env(t)) e->SetStaticBooleanField(static_cast<jclass>(unwrap_jobject(t.get_reg(1))), unwrap_fid(t.get_reg(2)), static_cast<jboolean>(t.get_reg(3))); }

// Strings
void jni_NewStringUTF(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jstring s = env ? env->NewStringUTF(guest_str(t.get_reg(1))) : nullptr;
    uint32_t h = wrap_jobject(env, s); if (s) env->DeleteLocalRef(s); t.ret_u32(h);
}
void jni_GetStringUTFLength(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jstring s = static_cast<jstring>(unwrap_jobject(t.get_reg(1)));
    t.ret_s32((env && s) ? env->GetStringUTFLength(s) : 0);
}
void jni_GetStringUTFChars(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jstring s = static_cast<jstring>(unwrap_jobject(t.get_reg(1)));
    if (!env || !s) {
        LOGW("GetStringUTFChars(null) from LR=0x%08x", t.get_lr());
        t.ret_u32(0);
        return;
    }
    jboolean is_copy = JNI_FALSE;
    const char* utf = env->GetStringUTFChars(s, &is_copy);
    if (t.get_reg(2)) guest_write<uint8_t>(t.get_reg(2), 1);
    if (!utf) { t.ret_u32(0); return; }
    uint32_t gbuf = guest_strdup(utf);
    env->ReleaseStringUTFChars(s, utf);
    t.ret_u32(gbuf);
}
void jni_ReleaseStringUTFChars(GuestThread& t) { guest_free(t.get_reg(2)); }
void jni_GetStringLength(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jstring s = static_cast<jstring>(unwrap_jobject(t.get_reg(1)));
    t.ret_s32((env && s) ? env->GetStringLength(s) : 0);
}
void jni_GetStringChars(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jstring s = static_cast<jstring>(unwrap_jobject(t.get_reg(1)));
    if (!env || !s) { t.ret_u32(0); return; }
    jsize len = env->GetStringLength(s);
    const jchar* ch = env->GetStringChars(s, nullptr);
    if (t.get_reg(2)) guest_write<uint8_t>(t.get_reg(2), 1);
    uint32_t gbuf = guest_malloc(static_cast<uint32_t>((len + 1) * 2));
    if (gbuf && ch) std::memcpy(guest_to_host(gbuf), ch, static_cast<size_t>(len) * 2);
    if (ch) env->ReleaseStringChars(s, ch);
    t.ret_u32(gbuf);
}
void jni_ReleaseStringChars(GuestThread& t) { guest_free(t.get_reg(2)); }
void jni_NewString(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jstring s = env ? env->NewString(static_cast<const jchar*>(guest_to_host_const(t.get_reg(1))), static_cast<jsize>(t.get_reg(2))) : nullptr;
    uint32_t h = wrap_jobject(env, s); if (s) env->DeleteLocalRef(s); t.ret_u32(h);
}

// Arrays
void jni_GetArrayLength(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jarray a = static_cast<jarray>(unwrap_jobject(t.get_reg(1)));
    t.ret_s32((env && a) ? env->GetArrayLength(a) : 0);
}
void jni_NewObjectArray(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jobjectArray a = env ? env->NewObjectArray(static_cast<jsize>(t.get_reg(1)),
                                             static_cast<jclass>(unwrap_jobject(t.get_reg(2))),
                                             unwrap_jobject(t.get_reg(3))) : nullptr;
    uint32_t h = wrap_jobject(env, a); if (a) env->DeleteLocalRef(a); t.ret_u32(h);
}
void jni_GetObjectArrayElement(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jobject o = env ? env->GetObjectArrayElement(static_cast<jobjectArray>(unwrap_jobject(t.get_reg(1))), static_cast<jsize>(t.get_reg(2))) : nullptr;
    uint32_t h = wrap_jobject(env, o); if (o) env->DeleteLocalRef(o); t.ret_u32(h);
}
void jni_SetObjectArrayElement(GuestThread& t) {
    if (auto* e = get_host_env(t)) {
        e->SetObjectArrayElement(static_cast<jobjectArray>(unwrap_jobject(t.get_reg(1))),
                                 static_cast<jsize>(t.get_reg(2)), unwrap_jobject(t.get_reg(3)));
    }
}

#define DEF_PRIM_ARRAY(JName, JType, JArr, ElemSz) \
    void jni_New##JName##Array(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); \
        JArr a = env ? env->New##JName##Array(static_cast<jsize>(t.get_reg(1))) : nullptr; \
        uint32_t h = wrap_jobject(env, a); if (a) env->DeleteLocalRef(a); t.ret_u32(h); \
    } \
    void jni_Get##JName##ArrayElements(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); \
        JArr a = static_cast<JArr>(unwrap_jobject(t.get_reg(1))); \
        if (!env || !a) { t.ret_u32(0); return; } \
        jsize len = env->GetArrayLength(a); \
        JType* p = env->Get##JName##ArrayElements(a, nullptr); \
        if (t.get_reg(2)) guest_write<uint8_t>(t.get_reg(2), 1); \
        uint32_t gbuf = guest_malloc(static_cast<uint32_t>(len * ElemSz + 4)); \
        if (gbuf && p) std::memcpy(guest_to_host(gbuf), p, static_cast<size_t>(len) * ElemSz); \
        { std::lock_guard<std::mutex> lock(g_jni_mutex); g_pin_map[gbuf] = {p, ElemSz}; } \
        t.ret_u32(gbuf); \
    } \
    void jni_Release##JName##ArrayElements(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); \
        JArr a = static_cast<JArr>(unwrap_jobject(t.get_reg(1))); \
        uint32_t gbuf = t.get_reg(2); \
        jint mode = static_cast<jint>(t.get_reg(3)); \
        void* hp = nullptr; \
        { std::lock_guard<std::mutex> lock(g_jni_mutex); auto it = g_pin_map.find(gbuf); if (it != g_pin_map.end()) { hp = it->second.host_ptr; if (mode != JNI_COMMIT) g_pin_map.erase(it); } } \
        if (env && a && hp) { \
            if (mode != JNI_ABORT) { \
                jsize len = env->GetArrayLength(a); \
                std::memcpy(hp, guest_to_host_const(gbuf), static_cast<size_t>(len) * ElemSz); \
            } \
            env->Release##JName##ArrayElements(a, static_cast<JType*>(hp), mode); \
        } \
        if (mode != JNI_COMMIT) guest_free(gbuf); \
    } \
    void jni_Get##JName##ArrayRegion(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); \
        if (env) env->Get##JName##ArrayRegion(static_cast<JArr>(unwrap_jobject(t.get_reg(1))), \
                                              static_cast<jsize>(t.get_reg(2)), static_cast<jsize>(t.get_reg(3)), \
                                              static_cast<JType*>(guest_to_host(guest_read<uint32_t>(t.get_sp())))); \
    } \
    void jni_Set##JName##ArrayRegion(GuestThread& t) { \
        JNIEnv* env = get_host_env(t); \
        if (env) env->Set##JName##ArrayRegion(static_cast<JArr>(unwrap_jobject(t.get_reg(1))), \
                                              static_cast<jsize>(t.get_reg(2)), static_cast<jsize>(t.get_reg(3)), \
                                              static_cast<const JType*>(guest_to_host_const(guest_read<uint32_t>(t.get_sp())))); \
    }

DEF_PRIM_ARRAY(Boolean, jboolean, jbooleanArray, 1)
DEF_PRIM_ARRAY(Byte, jbyte, jbyteArray, 1)
DEF_PRIM_ARRAY(Char, jchar, jcharArray, 2)
DEF_PRIM_ARRAY(Short, jshort, jshortArray, 2)
DEF_PRIM_ARRAY(Int, jint, jintArray, 4)
DEF_PRIM_ARRAY(Long, jlong, jlongArray, 8)
DEF_PRIM_ARRAY(Float, jfloat, jfloatArray, 4)
DEF_PRIM_ARRAY(Double, jdouble, jdoubleArray, 8)

void jni_RegisterNatives(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jclass cls = static_cast<jclass>(unwrap_jobject(t.get_reg(1)));
    uint32_t methods_va = t.get_reg(2);
    jint n = static_cast<jint>(t.get_reg(3));
    if (!env || !cls || !methods_va || n <= 0) { t.ret_s32(JNI_ERR); return; }

    struct GuestJNINativeMethod { uint32_t name; uint32_t sig; uint32_t fnPtr; };
    std::vector<JNINativeMethod> host_methods(n);
    for (jint i = 0; i < n; ++i) {
        auto gm = guest_read<GuestJNINativeMethod>(methods_va + i * sizeof(GuestJNINativeMethod));
        const char* mname = guest_str(gm.name);
        const char* msig = guest_str(gm.sig);
        host_methods[i].name = mname;
        host_methods[i].signature = msig;
        host_methods[i].fnPtr = create_jni_trampoline(gm.fnPtr, msig, false);
    }
    t.ret_s32(env->RegisterNatives(cls, host_methods.data(), n));
}
void jni_UnregisterNatives(GuestThread& t) {
    auto* e = get_host_env(t);
    t.ret_s32(e ? e->UnregisterNatives(static_cast<jclass>(unwrap_jobject(t.get_reg(1)))) : JNI_OK);
}
void jni_MonitorEnter(GuestThread& t) { auto* e = get_host_env(t); t.ret_s32(e ? e->MonitorEnter(unwrap_jobject(t.get_reg(1))) : 0); }
void jni_MonitorExit(GuestThread& t) { auto* e = get_host_env(t); t.ret_s32(e ? e->MonitorExit(unwrap_jobject(t.get_reg(1))) : 0); }
void jni_GetJavaVM(GuestThread& t) {
    if (t.get_reg(1)) guest_write<uint32_t>(t.get_reg(1), g_guest_vm_va);
    t.ret_s32(JNI_OK);
}
void jni_GetStringRegion(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    if (env) env->GetStringRegion(static_cast<jstring>(unwrap_jobject(t.get_reg(1))),
                                  static_cast<jsize>(t.get_reg(2)), static_cast<jsize>(t.get_reg(3)),
                                  static_cast<jchar*>(guest_to_host(guest_read<uint32_t>(t.get_sp()))));
}
void jni_GetStringUTFRegion(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    if (env) env->GetStringUTFRegion(static_cast<jstring>(unwrap_jobject(t.get_reg(1))),
                                     static_cast<jsize>(t.get_reg(2)), static_cast<jsize>(t.get_reg(3)),
                                     guest_str_mut(guest_read<uint32_t>(t.get_sp())));
}
void jni_GetPrimitiveArrayCritical(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jarray a = static_cast<jarray>(unwrap_jobject(t.get_reg(1)));
    if (!env || !a) { t.ret_u32(0); return; }

    static std::once_flag cls_once;
    static jclass cls_Z = nullptr, cls_B = nullptr, cls_C = nullptr, cls_S = nullptr;
    static jclass cls_I = nullptr, cls_F = nullptr, cls_J = nullptr, cls_D = nullptr;
    std::call_once(cls_once, [env]() {
        auto load_cls = [env](const char* sig) -> jclass {
            jclass c = env->FindClass(sig);
            if (!c) return nullptr;
            jclass g = static_cast<jclass>(env->NewGlobalRef(c));
            env->DeleteLocalRef(c);
            return g;
        };
        cls_Z = load_cls("[Z");
        cls_B = load_cls("[B");
        cls_C = load_cls("[C");
        cls_S = load_cls("[S");
        cls_I = load_cls("[I");
        cls_F = load_cls("[F");
        cls_J = load_cls("[J");
        cls_D = load_cls("[D");
    });

    size_t elem_sz = 1;
    if ((cls_C && env->IsInstanceOf(a, cls_C)) || (cls_S && env->IsInstanceOf(a, cls_S))) elem_sz = 2;
    else if ((cls_I && env->IsInstanceOf(a, cls_I)) || (cls_F && env->IsInstanceOf(a, cls_F))) elem_sz = 4;
    else if ((cls_J && env->IsInstanceOf(a, cls_J)) || (cls_D && env->IsInstanceOf(a, cls_D))) elem_sz = 8;

    jsize len = env->GetArrayLength(a);
    void* p = env->GetPrimitiveArrayCritical(a, nullptr);
    if (t.get_reg(2)) guest_write<uint8_t>(t.get_reg(2), 1);
    uint32_t total = static_cast<uint32_t>(len) * static_cast<uint32_t>(elem_sz);
    uint32_t gbuf = guest_malloc(total ? total : 4);
    if (gbuf && p && total) std::memcpy(guest_to_host(gbuf), p, total);
    { std::lock_guard<std::mutex> lock(g_jni_mutex); g_pin_map[gbuf] = {p, elem_sz}; }
    t.ret_u32(gbuf);
}
void jni_ReleasePrimitiveArrayCritical(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    jarray a = static_cast<jarray>(unwrap_jobject(t.get_reg(1)));
    uint32_t gbuf = t.get_reg(2);
    jint mode = static_cast<jint>(t.get_reg(3));
    void* hp = nullptr;
    size_t elem_sz = 1;
    {
        std::lock_guard<std::mutex> lock(g_jni_mutex);
        auto it = g_pin_map.find(gbuf);
        if (it != g_pin_map.end()) {
            hp = it->second.host_ptr;
            elem_sz = it->second.elem_sz;
            if (mode != JNI_COMMIT) g_pin_map.erase(it);
        }
    }
    if (env && a && hp) {
        if (mode != JNI_ABORT) {
            jsize len = env->GetArrayLength(a);
            std::memcpy(hp, guest_to_host_const(gbuf), static_cast<size_t>(len) * elem_sz);
        }
        env->ReleasePrimitiveArrayCritical(a, hp, mode);
    }
    if (mode != JNI_COMMIT) guest_free(gbuf);
}
void jni_GetDirectBufferAddress(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    void* p = env ? env->GetDirectBufferAddress(unwrap_jobject(t.get_reg(1))) : nullptr;
    t.ret_u32(host_to_guest(p));
}
void jni_GetDirectBufferCapacity(GuestThread& t) {
    JNIEnv* env = get_host_env(t);
    t.ret_u64(env ? static_cast<uint64_t>(env->GetDirectBufferCapacity(unwrap_jobject(t.get_reg(1)))) : 0);
}
void jni_GetObjectRefType(GuestThread& t) {
    uint32_t h = t.get_reg(1);
    if (!h) { t.ret_s32(JNIInvalidRefType); return; }
    uint32_t idx = handle_idx(h);
    uint32_t gen = handle_gen(h);
    std::lock_guard<std::mutex> lock(g_jni_mutex);
    if (idx > 0 && idx < g_obj_table.size() && g_obj_table[idx].gen == gen && g_obj_table[idx].ref) {
        t.ret_s32(g_obj_table[idx].is_global ? JNIGlobalRefType : JNILocalRefType);
    } else {
        t.ret_s32(JNIInvalidRefType);
    }
}
void jni_StubZero(GuestThread& t) {
    LOGW("Unimplemented JNI slot called! PC=0x%08x LR=0x%08x", t.get_pc(), t.get_lr());
    t.ret_u32(0);
}

// ---------- Java Reflection JNI Auto-Binder ----------
static std::string mangle_jni_str(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '_') out += "_1";
        else if (c == ';') out += "_2";
        else if (c == '[') out += "_3";
        else if (c == '/' || c == '.') out += "_";
        else out += c;
    }
    return out;
}

static std::string class_to_sig(JNIEnv* env, jclass cls) {
    jclass cls_cls = env->FindClass("java/lang/Class");
    jmethodID get_name = env->GetMethodID(cls_cls, "getName", "()Ljava/lang/String;");
    jstring jname = static_cast<jstring>(env->CallObjectMethod(cls, get_name));
    const char* cname = env->GetStringUTFChars(jname, nullptr);
    std::string name(cname ? cname : "");
    env->ReleaseStringUTFChars(jname, cname);
    env->DeleteLocalRef(jname);
    env->DeleteLocalRef(cls_cls);

    if (name == "void") return "V";
    if (name == "boolean") return "Z";
    if (name == "byte") return "B";
    if (name == "char") return "C";
    if (name == "short") return "S";
    if (name == "int") return "I";
    if (name == "long") return "J";
    if (name == "float") return "F";
    if (name == "double") return "D";
    for (char& c : name) if (c == '.') c = '/';
    if (!name.empty() && name[0] == '[') return name;
    return "L" + name + ";";
}

} // namespace

void init_jni_bridge(JavaVM* host_vm) {
    g_host_vm = host_vm;
    if (g_guest_vm_va) return;

    uint32_t stub = register_hle_function("__jni_stub_zero", jni_StubZero);

    // 1. JavaVM vtable (8 slots: 3 reserved + DestroyJavaVM, AttachCurrentThread, DetachCurrentThread, GetEnv, AttachCurrentThreadAsDaemon)
    g_guest_vm_vtable = guest_alloc_hle_data(8 * 4, 4);
    uint32_t vm_fns[8] = {
        0, 0, 0,
        register_hle_function("__jni_vm_DestroyJavaVM", jni_vm_DestroyJavaVM),
        register_hle_function("__jni_vm_AttachCurrentThread", jni_vm_AttachCurrentThread),
        register_hle_function("__jni_vm_DetachCurrentThread", jni_vm_DetachCurrentThread),
        register_hle_function("__jni_vm_GetEnv", jni_vm_GetEnv),
        register_hle_function("__jni_vm_AttachCurrentThreadAsDaemon", jni_vm_AttachCurrentThread),
    };
    for (int i = 0; i < 8; ++i) guest_write(g_guest_vm_vtable + i * 4, vm_fns[i]);

    g_guest_vm_va = guest_alloc_hle_data(4, 4);
    guest_write(g_guest_vm_va, g_guest_vm_vtable);

    // 2. JNIEnv vtable (233 slots per NDK jni.h)
    g_guest_env_vtable = guest_alloc_hle_data(235 * 4, 4);
    for (int i = 0; i < 235; ++i) guest_write(g_guest_env_vtable + i * 4, stub);

    auto set_slot = [&](int idx, const char* name, HleHandler fn) {
        guest_write(g_guest_env_vtable + idx * 4, register_hle_function(name, fn));
    };

    set_slot(4, "__jni_GetVersion", jni_GetVersion);
    set_slot(6, "__jni_FindClass", jni_FindClass);
    set_slot(10, "__jni_GetSuperclass", jni_GetSuperclass);
    set_slot(11, "__jni_IsAssignableFrom", jni_IsAssignableFrom);
    set_slot(13, "__jni_Throw", jni_Throw);
    set_slot(14, "__jni_ThrowNew", jni_ThrowNew);
    set_slot(15, "__jni_ExceptionOccurred", jni_ExceptionOccurred);
    set_slot(16, "__jni_ExceptionDescribe", jni_ExceptionDescribe);
    set_slot(17, "__jni_ExceptionClear", jni_ExceptionClear);
    set_slot(18, "__jni_FatalError", jni_FatalError);
    set_slot(19, "__jni_PushLocalFrame", jni_PushLocalFrame);
    set_slot(20, "__jni_PopLocalFrame", jni_PopLocalFrame);
    set_slot(21, "__jni_NewGlobalRef", jni_NewGlobalRef);
    set_slot(22, "__jni_DeleteGlobalRef", jni_DeleteGlobalRef);
    set_slot(23, "__jni_DeleteLocalRef", jni_DeleteLocalRef);
    set_slot(24, "__jni_IsSameObject", jni_IsSameObject);
    set_slot(25, "__jni_NewLocalRef", jni_NewLocalRef);
    set_slot(26, "__jni_EnsureLocalCapacity", jni_EnsureLocalCapacity);
    set_slot(27, "__jni_AllocObject", jni_AllocObject);
    set_slot(28, "__jni_NewObject", jni_NewObject);
    set_slot(29, "__jni_NewObjectV", jni_NewObjectV);
    set_slot(30, "__jni_NewObjectA", jni_NewObjectA);
    set_slot(31, "__jni_GetObjectClass", jni_GetObjectClass);
    set_slot(32, "__jni_IsInstanceOf", jni_IsInstanceOf);
    set_slot(33, "__jni_GetMethodID", jni_GetMethodID);

    set_slot(34, "__jni_CallObjectMethod", jni_CallObjectMethod);
    set_slot(35, "__jni_CallObjectMethodV", jni_CallObjectMethodV);
    set_slot(36, "__jni_CallObjectMethodA", jni_CallObjectMethodA);
    set_slot(37, "__jni_CallBooleanMethod", jni_CallBooleanMethod);
    set_slot(38, "__jni_CallBooleanMethodV", jni_CallBooleanMethodV);
    set_slot(39, "__jni_CallBooleanMethodA", jni_CallBooleanMethodA);
    set_slot(40, "__jni_CallByteMethod", jni_CallByteMethod);
    set_slot(41, "__jni_CallByteMethodV", jni_CallByteMethodV);
    set_slot(42, "__jni_CallByteMethodA", jni_CallByteMethodA);
    set_slot(43, "__jni_CallCharMethod", jni_CallCharMethod);
    set_slot(44, "__jni_CallCharMethodV", jni_CallCharMethodV);
    set_slot(45, "__jni_CallCharMethodA", jni_CallCharMethodA);
    set_slot(46, "__jni_CallShortMethod", jni_CallShortMethod);
    set_slot(47, "__jni_CallShortMethodV", jni_CallShortMethodV);
    set_slot(48, "__jni_CallShortMethodA", jni_CallShortMethodA);
    set_slot(49, "__jni_CallIntMethod", jni_CallIntMethod);
    set_slot(50, "__jni_CallIntMethodV", jni_CallIntMethodV);
    set_slot(51, "__jni_CallIntMethodA", jni_CallIntMethodA);
    set_slot(52, "__jni_CallLongMethod", jni_CallLongMethod);
    set_slot(53, "__jni_CallLongMethodV", jni_CallLongMethodV);
    set_slot(54, "__jni_CallLongMethodA", jni_CallLongMethodA);
    set_slot(55, "__jni_CallFloatMethod", jni_CallFloatMethod);
    set_slot(56, "__jni_CallFloatMethodV", jni_CallFloatMethodV);
    set_slot(57, "__jni_CallFloatMethodA", jni_CallFloatMethodA);
    set_slot(58, "__jni_CallDoubleMethod", jni_CallDoubleMethod);
    set_slot(59, "__jni_CallDoubleMethodV", jni_CallDoubleMethodV);
    set_slot(60, "__jni_CallDoubleMethodA", jni_CallDoubleMethodA);
    set_slot(61, "__jni_CallVoidMethod", jni_CallVoidMethod);
    set_slot(62, "__jni_CallVoidMethodV", jni_CallVoidMethodV);
    set_slot(63, "__jni_CallVoidMethodA", jni_CallVoidMethodA);

    set_slot(64, "__jni_CallNonvirtualObjectMethod", jni_CallNonvirtualObjectMethod);
    set_slot(65, "__jni_CallNonvirtualObjectMethodV", jni_CallNonvirtualObjectMethodV);
    set_slot(66, "__jni_CallNonvirtualObjectMethodA", jni_CallNonvirtualObjectMethodA);
    set_slot(67, "__jni_CallNonvirtualBooleanMethod", jni_CallNonvirtualBooleanMethod);
    set_slot(68, "__jni_CallNonvirtualBooleanMethodV", jni_CallNonvirtualBooleanMethodV);
    set_slot(69, "__jni_CallNonvirtualBooleanMethodA", jni_CallNonvirtualBooleanMethodA);
    set_slot(79, "__jni_CallNonvirtualIntMethod", jni_CallNonvirtualIntMethod);
    set_slot(80, "__jni_CallNonvirtualIntMethodV", jni_CallNonvirtualIntMethodV);
    set_slot(81, "__jni_CallNonvirtualIntMethodA", jni_CallNonvirtualIntMethodA);
    set_slot(82, "__jni_CallNonvirtualLongMethod", jni_CallNonvirtualLongMethod);
    set_slot(83, "__jni_CallNonvirtualLongMethodV", jni_CallNonvirtualLongMethodV);
    set_slot(84, "__jni_CallNonvirtualLongMethodA", jni_CallNonvirtualLongMethodA);
    set_slot(85, "__jni_CallNonvirtualFloatMethod", jni_CallNonvirtualFloatMethod);
    set_slot(86, "__jni_CallNonvirtualFloatMethodV", jni_CallNonvirtualFloatMethodV);
    set_slot(87, "__jni_CallNonvirtualFloatMethodA", jni_CallNonvirtualFloatMethodA);
    set_slot(91, "__jni_CallNonvirtualVoidMethod", jni_CallNonvirtualVoidMethod);
    set_slot(92, "__jni_CallNonvirtualVoidMethodV", jni_CallNonvirtualVoidMethodV);
    set_slot(93, "__jni_CallNonvirtualVoidMethodA", jni_CallNonvirtualVoidMethodA);

    set_slot(94, "__jni_GetFieldID", jni_GetFieldID);
    set_slot(95, "__jni_GetObjectField", jni_GetObjectField);
    set_slot(96, "__jni_GetBooleanField", jni_GetBooleanField);
    set_slot(97, "__jni_GetByteField", jni_GetByteField);
    set_slot(98, "__jni_GetCharField", jni_GetCharField);
    set_slot(99, "__jni_GetShortField", jni_GetShortField);
    set_slot(100, "__jni_GetIntField", jni_GetIntField);
    set_slot(101, "__jni_GetLongField", jni_GetLongField);
    set_slot(102, "__jni_GetFloatField", jni_GetFloatField);
    set_slot(103, "__jni_GetDoubleField", jni_GetDoubleField);
    set_slot(104, "__jni_SetObjectField", jni_SetObjectField);
    set_slot(105, "__jni_SetBooleanField", jni_SetBooleanField);
    set_slot(106, "__jni_SetByteField", jni_SetByteField);
    set_slot(107, "__jni_SetCharField", jni_SetCharField);
    set_slot(108, "__jni_SetShortField", jni_SetShortField);
    set_slot(109, "__jni_SetIntField", jni_SetIntField);
    set_slot(110, "__jni_SetLongField", jni_SetLongField);
    set_slot(111, "__jni_SetFloatField", jni_SetFloatField);
    set_slot(112, "__jni_SetDoubleField", jni_SetDoubleField);

    set_slot(113, "__jni_GetStaticMethodID", jni_GetStaticMethodID);
    set_slot(114, "__jni_CallStaticObjectMethod", jni_CallStaticObjectMethod);
    set_slot(115, "__jni_CallStaticObjectMethodV", jni_CallStaticObjectMethodV);
    set_slot(116, "__jni_CallStaticObjectMethodA", jni_CallStaticObjectMethodA);
    set_slot(117, "__jni_CallStaticBooleanMethod", jni_CallStaticBooleanMethod);
    set_slot(118, "__jni_CallStaticBooleanMethodV", jni_CallStaticBooleanMethodV);
    set_slot(119, "__jni_CallStaticBooleanMethodA", jni_CallStaticBooleanMethodA);
    set_slot(120, "__jni_CallStaticByteMethod", jni_CallStaticByteMethod);
    set_slot(121, "__jni_CallStaticByteMethodV", jni_CallStaticByteMethodV);
    set_slot(122, "__jni_CallStaticByteMethodA", jni_CallStaticByteMethodA);
    set_slot(123, "__jni_CallStaticCharMethod", jni_CallStaticCharMethod);
    set_slot(124, "__jni_CallStaticCharMethodV", jni_CallStaticCharMethodV);
    set_slot(125, "__jni_CallStaticCharMethodA", jni_CallStaticCharMethodA);
    set_slot(126, "__jni_CallStaticShortMethod", jni_CallStaticShortMethod);
    set_slot(127, "__jni_CallStaticShortMethodV", jni_CallStaticShortMethodV);
    set_slot(128, "__jni_CallStaticShortMethodA", jni_CallStaticShortMethodA);
    set_slot(129, "__jni_CallStaticIntMethod", jni_CallStaticIntMethod);
    set_slot(130, "__jni_CallStaticIntMethodV", jni_CallStaticIntMethodV);
    set_slot(131, "__jni_CallStaticIntMethodA", jni_CallStaticIntMethodA);
    set_slot(132, "__jni_CallStaticLongMethod", jni_CallStaticLongMethod);
    set_slot(133, "__jni_CallStaticLongMethodV", jni_CallStaticLongMethodV);
    set_slot(134, "__jni_CallStaticLongMethodA", jni_CallStaticLongMethodA);
    set_slot(135, "__jni_CallStaticFloatMethod", jni_CallStaticFloatMethod);
    set_slot(136, "__jni_CallStaticFloatMethodV", jni_CallStaticFloatMethodV);
    set_slot(137, "__jni_CallStaticFloatMethodA", jni_CallStaticFloatMethodA);
    set_slot(138, "__jni_CallStaticDoubleMethod", jni_CallStaticDoubleMethod);
    set_slot(139, "__jni_CallStaticDoubleMethodV", jni_CallStaticDoubleMethodV);
    set_slot(140, "__jni_CallStaticDoubleMethodA", jni_CallStaticDoubleMethodA);
    set_slot(141, "__jni_CallStaticVoidMethod", jni_CallStaticVoidMethod);
    set_slot(142, "__jni_CallStaticVoidMethodV", jni_CallStaticVoidMethodV);
    set_slot(143, "__jni_CallStaticVoidMethodA", jni_CallStaticVoidMethodA);

    set_slot(144, "__jni_GetStaticFieldID", jni_GetStaticFieldID);
    set_slot(145, "__jni_GetStaticObjectField", jni_GetStaticObjectField);
    set_slot(146, "__jni_GetStaticBooleanField", jni_GetStaticBooleanField);
    set_slot(147, "__jni_GetStaticByteField", jni_GetStaticByteField);
    set_slot(148, "__jni_GetStaticCharField", jni_GetStaticCharField);
    set_slot(149, "__jni_GetStaticShortField", jni_GetStaticShortField);
    set_slot(150, "__jni_GetStaticIntField", jni_GetStaticIntField);
    set_slot(151, "__jni_GetStaticLongField", jni_GetStaticLongField);
    set_slot(152, "__jni_GetStaticFloatField", jni_GetStaticFloatField);
    set_slot(153, "__jni_GetStaticDoubleField", jni_GetStaticDoubleField);
    set_slot(154, "__jni_SetStaticObjectField", jni_SetStaticObjectField);
    set_slot(155, "__jni_SetStaticBooleanField", jni_SetStaticBooleanField);
    set_slot(159, "__jni_SetStaticIntField", jni_SetStaticIntField);

    set_slot(163, "__jni_NewString", jni_NewString);
    set_slot(164, "__jni_GetStringLength", jni_GetStringLength);
    set_slot(165, "__jni_GetStringChars", jni_GetStringChars);
    set_slot(166, "__jni_ReleaseStringChars", jni_ReleaseStringChars);
    set_slot(167, "__jni_NewStringUTF", jni_NewStringUTF);
    set_slot(168, "__jni_GetStringUTFLength", jni_GetStringUTFLength);
    set_slot(169, "__jni_GetStringUTFChars", jni_GetStringUTFChars);
    set_slot(170, "__jni_ReleaseStringUTFChars", jni_ReleaseStringUTFChars);

    set_slot(171, "__jni_GetArrayLength", jni_GetArrayLength);
    set_slot(172, "__jni_NewObjectArray", jni_NewObjectArray);
    set_slot(173, "__jni_GetObjectArrayElement", jni_GetObjectArrayElement);
    set_slot(174, "__jni_SetObjectArrayElement", jni_SetObjectArrayElement);

    set_slot(175, "__jni_NewBooleanArray", jni_NewBooleanArray);
    set_slot(176, "__jni_NewByteArray", jni_NewByteArray);
    set_slot(177, "__jni_NewCharArray", jni_NewCharArray);
    set_slot(178, "__jni_NewShortArray", jni_NewShortArray);
    set_slot(179, "__jni_NewIntArray", jni_NewIntArray);
    set_slot(180, "__jni_NewLongArray", jni_NewLongArray);
    set_slot(181, "__jni_NewFloatArray", jni_NewFloatArray);
    set_slot(182, "__jni_NewDoubleArray", jni_NewDoubleArray);

    set_slot(183, "__jni_GetBooleanArrayElements", jni_GetBooleanArrayElements);
    set_slot(184, "__jni_GetByteArrayElements", jni_GetByteArrayElements);
    set_slot(185, "__jni_GetCharArrayElements", jni_GetCharArrayElements);
    set_slot(186, "__jni_GetShortArrayElements", jni_GetShortArrayElements);
    set_slot(187, "__jni_GetIntArrayElements", jni_GetIntArrayElements);
    set_slot(188, "__jni_GetLongArrayElements", jni_GetLongArrayElements);
    set_slot(189, "__jni_GetFloatArrayElements", jni_GetFloatArrayElements);
    set_slot(190, "__jni_GetDoubleArrayElements", jni_GetDoubleArrayElements);

    set_slot(191, "__jni_ReleaseBooleanArrayElements", jni_ReleaseBooleanArrayElements);
    set_slot(192, "__jni_ReleaseByteArrayElements", jni_ReleaseByteArrayElements);
    set_slot(193, "__jni_ReleaseCharArrayElements", jni_ReleaseCharArrayElements);
    set_slot(194, "__jni_ReleaseShortArrayElements", jni_ReleaseShortArrayElements);
    set_slot(195, "__jni_ReleaseIntArrayElements", jni_ReleaseIntArrayElements);
    set_slot(196, "__jni_ReleaseLongArrayElements", jni_ReleaseLongArrayElements);
    set_slot(197, "__jni_ReleaseFloatArrayElements", jni_ReleaseFloatArrayElements);
    set_slot(198, "__jni_ReleaseDoubleArrayElements", jni_ReleaseDoubleArrayElements);

    set_slot(199, "__jni_GetBooleanArrayRegion", jni_GetBooleanArrayRegion);
    set_slot(200, "__jni_GetByteArrayRegion", jni_GetByteArrayRegion);
    set_slot(201, "__jni_GetCharArrayRegion", jni_GetCharArrayRegion);
    set_slot(202, "__jni_GetShortArrayRegion", jni_GetShortArrayRegion);
    set_slot(203, "__jni_GetIntArrayRegion", jni_GetIntArrayRegion);
    set_slot(204, "__jni_GetLongArrayRegion", jni_GetLongArrayRegion);
    set_slot(205, "__jni_GetFloatArrayRegion", jni_GetFloatArrayRegion);
    set_slot(206, "__jni_GetDoubleArrayRegion", jni_GetDoubleArrayRegion);

    set_slot(207, "__jni_SetBooleanArrayRegion", jni_SetBooleanArrayRegion);
    set_slot(208, "__jni_SetByteArrayRegion", jni_SetByteArrayRegion);
    set_slot(209, "__jni_SetCharArrayRegion", jni_SetCharArrayRegion);
    set_slot(210, "__jni_SetShortArrayRegion", jni_SetShortArrayRegion);
    set_slot(211, "__jni_SetIntArrayRegion", jni_SetIntArrayRegion);
    set_slot(212, "__jni_SetLongArrayRegion", jni_SetLongArrayRegion);
    set_slot(213, "__jni_SetFloatArrayRegion", jni_SetFloatArrayRegion);
    set_slot(214, "__jni_SetDoubleArrayRegion", jni_SetDoubleArrayRegion);

    set_slot(215, "__jni_RegisterNatives", jni_RegisterNatives);
    set_slot(216, "__jni_UnregisterNatives", jni_UnregisterNatives);
    set_slot(217, "__jni_MonitorEnter", jni_MonitorEnter);
    set_slot(218, "__jni_MonitorExit", jni_MonitorExit);
    set_slot(219, "__jni_GetJavaVM", jni_GetJavaVM);
    set_slot(220, "__jni_GetStringRegion", jni_GetStringRegion);
    set_slot(221, "__jni_GetStringUTFRegion", jni_GetStringUTFRegion);
    set_slot(222, "__jni_GetPrimitiveArrayCritical", jni_GetPrimitiveArrayCritical);
    set_slot(223, "__jni_ReleasePrimitiveArrayCritical", jni_ReleasePrimitiveArrayCritical);
    set_slot(226, "__jni_NewWeakGlobalRef", jni_NewGlobalRef);
    set_slot(227, "__jni_DeleteWeakGlobalRef", jni_DeleteGlobalRef);
    set_slot(228, "__jni_ExceptionCheck", jni_ExceptionCheck);
    set_slot(230, "__jni_GetDirectBufferAddress", jni_GetDirectBufferAddress);
    set_slot(231, "__jni_GetDirectBufferCapacity", jni_GetDirectBufferCapacity);
    set_slot(232, "__jni_GetObjectRefType", jni_GetObjectRefType);
}

uint32_t get_guest_javavm() { return g_guest_vm_va; }

uint32_t wrap_host_jnienv(JNIEnv* env) {
    tl_host_env = env;
    if (!tl_guest_env_va) {
        tl_guest_env_va = guest_alloc_hle_data(4, 4);
        guest_write(tl_guest_env_va, g_guest_env_vtable);
    }
    return tl_guest_env_va;
}

uint32_t wrap_jobject(JNIEnv* env, jobject obj) {
    return alloc_obj_handle(env, obj, false);
}

uint32_t wrap_jobject_global(JNIEnv* env, jobject obj) {
    return alloc_obj_handle(env, obj, true);
}

jobject unwrap_jobject(uint32_t handle) {
    if (!handle) return nullptr;
    uint32_t idx = handle_idx(handle);
    uint32_t gen = handle_gen(handle);
    std::lock_guard<std::mutex> lock(g_jni_mutex);
    if (idx > 0 && idx < g_obj_table.size() && g_obj_table[idx].gen == gen) {
        return g_obj_table[idx].ref;
    }
    return nullptr;
}

void push_jni_local_frame() {
    tl_local_frames.emplace_back();
}

void pop_jni_local_frame(JNIEnv* env, uint32_t keep_handle) {
    if (tl_local_frames.empty()) return;
    std::vector<uint32_t> frame = std::move(tl_local_frames.back());
    tl_local_frames.pop_back();
    if (keep_handle != 0 && !tl_local_frames.empty()) {
        tl_local_frames.back().push_back(keep_handle);
    }
    for (uint32_t h : frame) {
        if (h != keep_handle) {
            release_obj_handle(env, h, true);
        }
    }
}

int bind_guest_java_exports(JNIEnv* env, LoadedElf* elf) {
    auto exports = list_guest_java_exports(elf);
    if (exports.empty()) return 0;

    std::unordered_map<std::string, uint32_t> export_map;
    for (const auto& ex : exports) {
        export_map[ex.name] = ex.va;
    }

    jclass cls_class = env->FindClass("java/lang/Class");
    jclass cls_method = env->FindClass("java/lang/reflect/Method");
    jclass cls_mod = env->FindClass("java/lang/reflect/Modifier");
    jmethodID mid_getDeclaredMethods = env->GetMethodID(cls_class, "getDeclaredMethods", "()[Ljava/lang/reflect/Method;");
    jmethodID mid_getName = env->GetMethodID(cls_method, "getName", "()Ljava/lang/String;");
    jmethodID mid_getModifiers = env->GetMethodID(cls_method, "getModifiers", "()I");
    jmethodID mid_getParamTypes = env->GetMethodID(cls_method, "getParameterTypes", "()[Ljava/lang/Class;");
    jmethodID mid_getReturnType = env->GetMethodID(cls_method, "getReturnType", "()Ljava/lang/Class;");
    jmethodID mid_isNative = env->GetStaticMethodID(cls_mod, "isNative", "(I)Z");
    jmethodID mid_isStatic = env->GetStaticMethodID(cls_mod, "isStatic", "(I)Z");

    // Extract candidate class names from Java_<pkg_cls>_<method> exports by checking longest matching prefix
    // Note: since Java class names rarely contain underscores except known ones (or we can try splitting at each '_')
    std::unordered_map<std::string, jclass> found_classes;
    for (const auto& ex : exports) {
        std::string rest = ex.name.substr(5); // strip "Java_"
        // Strip overload suffix "__..."
        auto dbl = rest.find("__");
        if (dbl != std::string::npos) rest = rest.substr(0, dbl);

        // Try splitting from right to left at '_'
        for (size_t pos = rest.rfind('_'); pos != std::string::npos && pos > 0; pos = rest.rfind('_', pos - 1)) {
            std::string cls_mangled = rest.substr(0, pos);
            if (found_classes.count(cls_mangled)) break;
            // Convert '_' -> '/' (note: _1 -> _ if any)
            std::string cls_slash;
            for (size_t i = 0; i < cls_mangled.size(); ++i) {
                if (cls_mangled[i] == '_' && i + 1 < cls_mangled.size() && cls_mangled[i + 1] == '1') {
                    cls_slash += '_'; ++i;
                } else if (cls_mangled[i] == '_') {
                    cls_slash += '/';
                } else {
                    cls_slash += cls_mangled[i];
                }
            }
            jclass c = env->FindClass(cls_slash.c_str());
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                c = nullptr;
            }
            if (c) {
                found_classes[cls_mangled] = static_cast<jclass>(env->NewGlobalRef(c));
                env->DeleteLocalRef(c);
                break;
            }
        }
    }

    int bound_total = 0;
    for (const auto& [cls_mangled, cls] : found_classes) {
        jobjectArray methods = static_cast<jobjectArray>(env->CallObjectMethod(cls, mid_getDeclaredMethods));
        jsize mcount = env->GetArrayLength(methods);

        std::vector<JNINativeMethod> to_reg;
        std::vector<std::string> str_pool;
        str_pool.reserve(mcount * 2);

        for (jsize i = 0; i < mcount; ++i) {
            jobject m = env->GetObjectArrayElement(methods, i);
            jint mods = env->CallIntMethod(m, mid_getModifiers);
            if (!env->CallStaticBooleanMethod(cls_mod, mid_isNative, mods)) {
                env->DeleteLocalRef(m);
                continue;
            }
            bool is_stat = env->CallStaticBooleanMethod(cls_mod, mid_isStatic, mods);

            jstring jname = static_cast<jstring>(env->CallObjectMethod(m, mid_getName));
            const char* cname = env->GetStringUTFChars(jname, nullptr);
            std::string mname(cname ? cname : "");
            env->ReleaseStringUTFChars(jname, cname);
            env->DeleteLocalRef(jname);

            jobjectArray ptypes = static_cast<jobjectArray>(env->CallObjectMethod(m, mid_getParamTypes));
            jsize pcount = env->GetArrayLength(ptypes);
            std::string arg_sig;
            std::string arg_mangled;
            for (jsize p = 0; p < pcount; ++p) {
                jclass pc = static_cast<jclass>(env->GetObjectArrayElement(ptypes, p));
                std::string ps = class_to_sig(env, pc);
                arg_sig += ps;
                arg_mangled += mangle_jni_str(ps);
                env->DeleteLocalRef(pc);
            }
            env->DeleteLocalRef(ptypes);

            jclass rc = static_cast<jclass>(env->CallObjectMethod(m, mid_getReturnType));
            std::string rsig = class_to_sig(env, rc);
            env->DeleteLocalRef(rc);
            env->DeleteLocalRef(m);

            std::string full_sig = "(" + arg_sig + ")" + rsig;
            std::string short_sym = "Java_" + cls_mangled + "_" + mangle_jni_str(mname);
            std::string long_sym = short_sym + "__" + arg_mangled;

            uint32_t va = 0;
            auto it_long = export_map.find(long_sym);
            if (it_long != export_map.end()) va = it_long->second;
            else {
                auto it_short = export_map.find(short_sym);
                if (it_short != export_map.end()) va = it_short->second;
            }

            if (va) {
                void* tramp = create_jni_trampoline(va, full_sig.c_str(), is_stat);
                if (tramp) {
                    str_pool.push_back(mname);
                    const char* nptr = str_pool.back().c_str();
                    str_pool.push_back(full_sig);
                    const char* sptr = str_pool.back().c_str();
                    to_reg.push_back({nptr, sptr, tramp});
                }
            } else {
                LOGW("No guest export for native method %s.%s%s", cls_mangled.c_str(), mname.c_str(), full_sig.c_str());
            }
        }
        env->DeleteLocalRef(methods);

        if (!to_reg.empty()) {
            jint rc = env->RegisterNatives(cls, to_reg.data(), static_cast<jint>(to_reg.size()));
            if (rc == JNI_OK) {
                bound_total += static_cast<int>(to_reg.size());
                LOGI("Bound %zu native methods on %s", to_reg.size(), cls_mangled.c_str());
            } else {
                LOGE("RegisterNatives failed on %s (rc=%d)", cls_mangled.c_str(), rc);
                if (env->ExceptionCheck()) env->ExceptionClear();
            }
        }
        env->DeleteGlobalRef(cls);
    }

    env->DeleteLocalRef(cls_class);
    env->DeleteLocalRef(cls_method);
    env->DeleteLocalRef(cls_mod);
    return bound_total;
}

extern "C" __attribute__((visibility("default")))
jint tinydroid32_shim_onload(JavaVM* vm, const char* lib_name) {
    static std::mutex g_init_mtx;
    static bool g_core_ready = false;
    {
        std::lock_guard<std::mutex> lock(g_init_mtx);
        if (!g_core_ready) {
            if (!init_guest_memory()) {
                LOGE("init_guest_memory failed!");
                return JNI_ERR;
            }
            register_hle_libc();
            register_hle_gles();
            register_hle_opensles();
            register_hle_android();
            register_hle_zlib();
            init_elf_loader();
            init_jni_bridge(vm);
            g_core_ready = true;
            LOGI("TinyDroid32 core initialized");
        }
    }

    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || !env) {
        return JNI_ERR;
    }

    LOGI("Shim loading 32-bit library: %s", lib_name);
    LoadedElf* elf = load_elf32_by_name(lib_name);
    if (!elf) {
        LOGE("Failed to load 32-bit ELF: %s", lib_name);
        return JNI_ERR;
    }

    bind_guest_java_exports(env, elf);

    if (elf->jni_onload_va) {
        push_jni_local_frame();
        GuestThread* gt = GuestThread::ensure_current();
        uint32_t regs[4] = {get_guest_javavm(), 0, 0, 0};
        jint rc = static_cast<jint>(gt->CallGuest(elf->jni_onload_va, regs));
        pop_jni_local_frame(env, 0);
        LOGI("Guest %s JNI_OnLoad returned 0x%x", lib_name, rc);
        return (rc > 0) ? rc : JNI_VERSION_1_6;
    }

    return JNI_VERSION_1_6;
}

} // namespace tinydroid32
