#include "cpu_thread.h"
#include "guest_mem.h"
#include "jni_bridge.h"

#include <android/log.h>
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <jni.h>
#include <mutex>
#include <unordered_map>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "TinyDroid32", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "TinyDroid32", __VA_ARGS__)

namespace tinydroid32 {

namespace {

void* g_libandroid = nullptr;
void* g_libjnigraphics = nullptr;

inline void* sym_android(const char* name) {
    if (!g_libandroid) g_libandroid = dlopen("libandroid.so", RTLD_NOW);
    return g_libandroid ? dlsym(g_libandroid, name) : nullptr;
}

inline void* sym_gfx(const char* name) {
    if (!g_libjnigraphics) g_libjnigraphics = dlopen("libjnigraphics.so", RTLD_NOW);
    return g_libjnigraphics ? dlsym(g_libjnigraphics, name) : nullptr;
}

inline uint32_t stack_arg(GuestThread& t, int idx) {
    return guest_read<uint32_t>(t.get_sp() + static_cast<uint32_t>(idx * 4));
}

// ---------- ANativeWindow ----------
void hle_ANativeWindow_fromSurface(GuestThread& t) {
    using Fn = void* (*)(JNIEnv*, jobject);
    static auto fn = reinterpret_cast<Fn>(sym_android("ANativeWindow_fromSurface"));
    JNIEnv* env = get_current_host_jnienv();
    jobject surf = unwrap_jobject(t.get_reg(1));
    void* win = (fn && env && surf) ? fn(env, surf) : nullptr;
    t.ret_u32(intern_opaque_handle(win));
}

void hle_ANativeWindow_acquire(GuestThread& t) {
    using Fn = void (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("ANativeWindow_acquire"));
    void* win = lookup_opaque_handle(t.get_reg(0));
    if (fn && win) fn(win);
}

void hle_ANativeWindow_release(GuestThread& t) {
    using Fn = void (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("ANativeWindow_release"));
    void* win = lookup_opaque_handle(t.get_reg(0));
    if (fn && win) fn(win);
}

void hle_ANativeWindow_getWidth(GuestThread& t) {
    using Fn = int32_t (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("ANativeWindow_getWidth"));
    void* win = lookup_opaque_handle(t.get_reg(0));
    t.ret_s32((fn && win) ? fn(win) : 0);
}

void hle_ANativeWindow_getHeight(GuestThread& t) {
    using Fn = int32_t (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("ANativeWindow_getHeight"));
    void* win = lookup_opaque_handle(t.get_reg(0));
    t.ret_s32((fn && win) ? fn(win) : 0);
}

void hle_ANativeWindow_getFormat(GuestThread& t) {
    using Fn = int32_t (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("ANativeWindow_getFormat"));
    void* win = lookup_opaque_handle(t.get_reg(0));
    t.ret_s32((fn && win) ? fn(win) : 0);
}

void hle_ANativeWindow_setBuffersGeometry(GuestThread& t) {
    using Fn = int32_t (*)(void*, int32_t, int32_t, int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_android("ANativeWindow_setBuffersGeometry"));
    void* win = lookup_opaque_handle(t.get_reg(0));
    t.ret_s32((fn && win) ? fn(win, static_cast<int32_t>(t.get_reg(1)),
                               static_cast<int32_t>(t.get_reg(2)),
                               static_cast<int32_t>(t.get_reg(3))) : -1);
}

// ---------- AAssetManager / AAsset / AAssetDir ----------
std::mutex g_asset_mutex;
std::unordered_map<uint32_t, uint32_t> g_asset_bufs; // asset_handle -> guest_buf

void hle_AAssetManager_fromJava(GuestThread& t) {
    using Fn = void* (*)(JNIEnv*, jobject);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAssetManager_fromJava"));
    JNIEnv* env = get_current_host_jnienv();
    jobject mgr = unwrap_jobject(t.get_reg(1));
    void* am = (fn && env && mgr) ? fn(env, mgr) : nullptr;
    t.ret_u32(intern_opaque_handle(am));
}

void hle_AAssetManager_open(GuestThread& t) {
    using Fn = void* (*)(void*, const char*, int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAssetManager_open"));
    void* am = lookup_opaque_handle(t.get_reg(0));
    const char* filename = guest_str(t.get_reg(1));
    int32_t mode = static_cast<int32_t>(t.get_reg(2));
    void* asset = (fn && am && filename) ? fn(am, filename, mode) : nullptr;
    t.ret_u32(intern_opaque_handle(asset));
}

void hle_AAssetManager_openDir(GuestThread& t) {
    using Fn = void* (*)(void*, const char*);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAssetManager_openDir"));
    void* am = lookup_opaque_handle(t.get_reg(0));
    const char* dirname = guest_str(t.get_reg(1));
    void* dir = (fn && am && dirname) ? fn(am, dirname) : nullptr;
    t.ret_u32(intern_opaque_handle(dir));
}

void hle_AAssetDir_getNextFileName(GuestThread& t) {
    using Fn = const char* (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAssetDir_getNextFileName"));
    void* dir = lookup_opaque_handle(t.get_reg(0));
    const char* name = (fn && dir) ? fn(dir) : nullptr;
    t.ret_u32(guest_intern_string(name));
}

void hle_AAssetDir_rewind(GuestThread& t) {
    using Fn = void (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAssetDir_rewind"));
    void* dir = lookup_opaque_handle(t.get_reg(0));
    if (fn && dir) fn(dir);
}

void hle_AAssetDir_close(GuestThread& t) {
    using Fn = void (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAssetDir_close"));
    uint32_t h = t.get_reg(0);
    void* dir = lookup_opaque_handle(h);
    if (fn && dir) fn(dir);
    erase_opaque_handle(h);
}

void hle_AAsset_read(GuestThread& t) {
    using Fn = int32_t (*)(void*, void*, size_t);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAsset_read"));
    void* asset = lookup_opaque_handle(t.get_reg(0));
    void* buf = guest_to_host(t.get_reg(1));
    uint32_t count = t.get_reg(2);
    t.ret_s32((fn && asset && buf) ? fn(asset, buf, count) : -1);
}

void hle_AAsset_seek(GuestThread& t) {
    using Fn = long (*)(void*, long, int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAsset_seek"));
    void* asset = lookup_opaque_handle(t.get_reg(0));
    int32_t offset = static_cast<int32_t>(t.get_reg(1));
    int32_t whence = static_cast<int32_t>(t.get_reg(2));
    t.ret_s32((fn && asset) ? static_cast<int32_t>(fn(asset, offset, whence)) : -1);
}

void hle_AAsset_seek64(GuestThread& t) {
    using Fn = int64_t (*)(void*, int64_t, int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAsset_seek64"));
    void* asset = lookup_opaque_handle(t.get_reg(0));
    int64_t offset = static_cast<int64_t>(t.get_reg(2) | (uint64_t(t.get_reg(3)) << 32));
    int32_t whence = static_cast<int32_t>(stack_arg(t, 0));
    int64_t r = (fn && asset) ? fn(asset, offset, whence) : -1;
    t.ret_u64(static_cast<uint64_t>(r));
}

void hle_AAsset_close(GuestThread& t) {
    using Fn = void (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAsset_close"));
    uint32_t h = t.get_reg(0);
    {
        std::lock_guard<std::mutex> lock(g_asset_mutex);
        auto it = g_asset_bufs.find(h);
        if (it != g_asset_bufs.end()) {
            guest_free(it->second);
            g_asset_bufs.erase(it);
        }
    }
    void* asset = lookup_opaque_handle(h);
    if (fn && asset) fn(asset);
    erase_opaque_handle(h);
}

void hle_AAsset_getLength(GuestThread& t) {
    using Fn = long (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAsset_getLength"));
    void* asset = lookup_opaque_handle(t.get_reg(0));
    t.ret_s32((fn && asset) ? static_cast<int32_t>(fn(asset)) : 0);
}

void hle_AAsset_getLength64(GuestThread& t) {
    using Fn = int64_t (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAsset_getLength64"));
    void* asset = lookup_opaque_handle(t.get_reg(0));
    t.ret_u64((fn && asset) ? static_cast<uint64_t>(fn(asset)) : 0);
}

void hle_AAsset_getRemainingLength(GuestThread& t) {
    using Fn = long (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAsset_getRemainingLength"));
    void* asset = lookup_opaque_handle(t.get_reg(0));
    t.ret_s32((fn && asset) ? static_cast<int32_t>(fn(asset)) : 0);
}

void hle_AAsset_getRemainingLength64(GuestThread& t) {
    using Fn = int64_t (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAsset_getRemainingLength64"));
    void* asset = lookup_opaque_handle(t.get_reg(0));
    t.ret_u64((fn && asset) ? static_cast<uint64_t>(fn(asset)) : 0);
}

void hle_AAsset_isAllocated(GuestThread& t) {
    using Fn = int32_t (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAsset_isAllocated"));
    void* asset = lookup_opaque_handle(t.get_reg(0));
    t.ret_s32((fn && asset) ? fn(asset) : 0);
}

void hle_AAsset_getBuffer(GuestThread& t) {
    using GetBufFn = const void* (*)(void*);
    using GetLenFn = long (*)(void*);
    static auto get_buf = reinterpret_cast<GetBufFn>(sym_android("AAsset_getBuffer"));
    static auto get_len = reinterpret_cast<GetLenFn>(sym_android("AAsset_getLength"));
    uint32_t h = t.get_reg(0);
    {
        std::lock_guard<std::mutex> lock(g_asset_mutex);
        auto it = g_asset_bufs.find(h);
        if (it != g_asset_bufs.end()) {
            t.ret_u32(it->second);
            return;
        }
    }
    void* asset = lookup_opaque_handle(h);
    const void* host_buf = (get_buf && asset) ? get_buf(asset) : nullptr;
    long len = (get_len && asset) ? get_len(asset) : 0;
    if (!host_buf || len <= 0) { t.ret_u32(0); return; }
    uint32_t gbuf = guest_malloc(static_cast<uint32_t>(len));
    if (!gbuf) { t.ret_u32(0); return; }
    std::memcpy(guest_to_host(gbuf), host_buf, static_cast<size_t>(len));
    {
        std::lock_guard<std::mutex> lock(g_asset_mutex);
        g_asset_bufs[h] = gbuf;
    }
    t.ret_u32(gbuf);
}

void hle_AAsset_openFileDescriptor(GuestThread& t) {
    using Fn = int32_t (*)(void*, long*, long*);
    static auto fn = reinterpret_cast<Fn>(sym_android("AAsset_openFileDescriptor"));
    void* asset = lookup_opaque_handle(t.get_reg(0));
    long start = 0, len = 0;
    int32_t fd = (fn && asset) ? fn(asset, &start, &len) : -1;
    if (fd >= 0) {
        if (t.get_reg(1)) guest_write<int32_t>(t.get_reg(1), static_cast<int32_t>(start));
        if (t.get_reg(2)) guest_write<int32_t>(t.get_reg(2), static_cast<int32_t>(len));
    }
    t.ret_s32(fd);
}

// ---------- libjnigraphics (AndroidBitmap_*) ----------
struct HostBitmapInfo {
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    int32_t  format;
    uint32_t flags;
};

struct LockedBitmapShadow {
    uint32_t guest_buf = 0;
    void*    host_pixels = nullptr;
    uint32_t byte_size = 0;
};
std::mutex g_bmp_mutex;
std::unordered_map<uint64_t, LockedBitmapShadow> g_locked_bitmaps;

void hle_AndroidBitmap_getInfo(GuestThread& t) {
    using Fn = int32_t (*)(JNIEnv*, jobject, HostBitmapInfo*);
    static auto fn = reinterpret_cast<Fn>(sym_gfx("AndroidBitmap_getInfo"));
    JNIEnv* env = get_current_host_jnienv();
    jobject bmp = unwrap_jobject(t.get_reg(1));
    HostBitmapInfo* info = static_cast<HostBitmapInfo*>(guest_to_host(t.get_reg(2)));
    t.ret_s32((fn && env && bmp && info) ? fn(env, bmp, info) : -1);
}

void hle_AndroidBitmap_lockPixels(GuestThread& t) {
    using GetInfoFn = int32_t (*)(JNIEnv*, jobject, HostBitmapInfo*);
    using LockFn = int32_t (*)(JNIEnv*, jobject, void**);
    using UnlockFn = int32_t (*)(JNIEnv*, jobject);
    static auto info_fn = reinterpret_cast<GetInfoFn>(sym_gfx("AndroidBitmap_getInfo"));
    static auto lock_fn = reinterpret_cast<LockFn>(sym_gfx("AndroidBitmap_lockPixels"));
    static auto unlock_fn = reinterpret_cast<UnlockFn>(sym_gfx("AndroidBitmap_unlockPixels"));

    JNIEnv* env = get_current_host_jnienv();
    uint32_t bmp_h = t.get_reg(1);
    jobject bmp = unwrap_jobject(bmp_h);
    uint32_t addr_ptr_va = t.get_reg(2);
    if (!info_fn || !lock_fn || !env || !bmp || !addr_ptr_va) {
        t.ret_s32(-1);
        return;
    }
    HostBitmapInfo info{};
    if (info_fn(env, bmp, &info) != 0) { t.ret_s32(-1); return; }
    void* host_px = nullptr;
    int32_t rc = lock_fn(env, bmp, &host_px);
    if (rc != 0 || !host_px) { t.ret_s32(rc ? rc : -1); return; }

    uint32_t sz = info.stride * info.height;
    uint32_t gbuf = guest_malloc(sz ? sz : 16);
    if (!gbuf) {
        if (unlock_fn) unlock_fn(env, bmp);
        t.ret_s32(-3);
        return;
    }
    if (sz > 0) std::memcpy(guest_to_host(gbuf), host_px, sz);
    {
        std::lock_guard<std::mutex> lock(g_bmp_mutex);
        auto it = g_locked_bitmaps.find(bmp_h);
        if (it != g_locked_bitmaps.end() && it->second.guest_buf) {
            guest_free(it->second.guest_buf);
        }
        g_locked_bitmaps[bmp_h] = {gbuf, host_px, sz};
    }
    guest_write<uint32_t>(addr_ptr_va, gbuf);
    t.ret_s32(0);
}

void hle_AndroidBitmap_unlockPixels(GuestThread& t) {
    using UnlockFn = int32_t (*)(JNIEnv*, jobject);
    static auto unlock_fn = reinterpret_cast<UnlockFn>(sym_gfx("AndroidBitmap_unlockPixels"));
    JNIEnv* env = get_current_host_jnienv();
    uint32_t bmp_h = t.get_reg(1);
    jobject bmp = unwrap_jobject(bmp_h);

    LockedBitmapShadow sh{};
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_bmp_mutex);
        auto it = g_locked_bitmaps.find(bmp_h);
        if (it != g_locked_bitmaps.end()) {
            sh = it->second;
            g_locked_bitmaps.erase(it);
            found = true;
        }
    }
    if (found && sh.host_pixels && sh.guest_buf && sh.byte_size > 0) {
        std::memcpy(sh.host_pixels, guest_to_host_const(sh.guest_buf), sh.byte_size);
    }
    int32_t rc = (unlock_fn && env && bmp) ? unlock_fn(env, bmp) : -1;
    if (found && sh.guest_buf) guest_free(sh.guest_buf);
    t.ret_s32(rc);
}

} // namespace

void register_hle_android() {
#define REG(fn) register_hle_function(#fn, hle_##fn)
    REG(ANativeWindow_fromSurface);
    REG(ANativeWindow_acquire);
    REG(ANativeWindow_release);
    REG(ANativeWindow_getWidth);
    REG(ANativeWindow_getHeight);
    REG(ANativeWindow_getFormat);
    REG(ANativeWindow_setBuffersGeometry);

    REG(AAssetManager_fromJava);
    REG(AAssetManager_open);
    REG(AAssetManager_openDir);
    REG(AAssetDir_getNextFileName);
    REG(AAssetDir_rewind);
    REG(AAssetDir_close);
    REG(AAsset_read);
    REG(AAsset_seek);
    REG(AAsset_seek64);
    REG(AAsset_close);
    REG(AAsset_getLength);
    REG(AAsset_getLength64);
    REG(AAsset_getRemainingLength);
    REG(AAsset_getRemainingLength64);
    REG(AAsset_isAllocated);
    REG(AAsset_getBuffer);
    REG(AAsset_openFileDescriptor);

    REG(AndroidBitmap_getInfo);
    REG(AndroidBitmap_lockPixels);
    REG(AndroidBitmap_unlockPixels);
#undef REG
}

} // namespace tinydroid32
