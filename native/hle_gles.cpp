#include "cpu_thread.h"
#include "guest_mem.h"

#include <android/log.h>
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "TinyDroid32", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "TinyDroid32", __VA_ARGS__)

namespace tinydroid32 {

namespace {

void* g_libgles2 = nullptr;
void* g_libegl = nullptr;

inline void* sym_gl(const char* name) {
    if (!g_libgles2) g_libgles2 = dlopen("libGLESv2.so", RTLD_NOW);
    return g_libgles2 ? dlsym(g_libgles2, name) : nullptr;
}

inline void* sym_egl(const char* name) {
    if (!g_libegl) g_libegl = dlopen("libEGL.so", RTLD_NOW);
    return g_libegl ? dlsym(g_libegl, name) : nullptr;
}

inline float u32_to_f32(uint32_t u) {
    float f;
    std::memcpy(&f, &u, 4);
    return f;
}

// 64-bit <-> 32-bit opaque handle table for EGLDisplay / EGLSurface
std::mutex g_egl_mutex;
std::unordered_map<uintptr_t, uint32_t> g_egl_to_32;
std::vector<uintptr_t> g_egl_from_32 = {0};

uint32_t intern_egl_ptr(void* p) {
    if (!p) return 0;
    uintptr_t v = reinterpret_cast<uintptr_t>(p);
    std::lock_guard<std::mutex> lock(g_egl_mutex);
    auto it = g_egl_to_32.find(v);
    if (it != g_egl_to_32.end()) return it->second;
    uint32_t h = static_cast<uint32_t>(g_egl_from_32.size());
    g_egl_from_32.push_back(v);
    g_egl_to_32[v] = h;
    return h;
}

void* lookup_egl_ptr(uint32_t h) {
    if (!h) return nullptr;
    std::lock_guard<std::mutex> lock(g_egl_mutex);
    if (h < g_egl_from_32.size()) return reinterpret_cast<void*>(g_egl_from_32[h]);
    return nullptr;
}

// Interned glGetString cache
std::mutex g_glstr_mutex;
std::unordered_map<uint32_t, uint32_t> g_glstr_cache;

// Stack argument helper (index 0 = first stack arg, i.e. 5th word arg)
inline uint32_t stack_arg(GuestThread& t, int idx) {
    return guest_read<uint32_t>(t.get_sp() + static_cast<uint32_t>(idx * 4));
}

// ---------- EGL ----------
void hle_eglGetCurrentDisplay(GuestThread& t) {
    using Fn = void* (*)();
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglGetCurrentDisplay"));
    t.ret_u32(fn ? intern_egl_ptr(fn()) : 0);
}

void hle_eglGetCurrentSurface(GuestThread& t) {
    using Fn = void* (*)(int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglGetCurrentSurface"));
    t.ret_u32(fn ? intern_egl_ptr(fn(static_cast<int32_t>(t.get_reg(0)))) : 0);
}

void hle_eglSwapBuffers(GuestThread& t) {
    using Fn = uint32_t (*)(void*, void*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglSwapBuffers"));
    void* dpy = lookup_egl_ptr(t.get_reg(0));
    void* surf = lookup_egl_ptr(t.get_reg(1));
    t.ret_u32(fn ? fn(dpy, surf) : 0);
}

// Extension functions for eglGetProcAddress
void hle_glDiscardFramebufferEXT(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, const uint32_t*);
    using GetProc = void* (*)(const char*);
    static Fn fn = []() -> Fn {
        auto gp = reinterpret_cast<GetProc>(sym_egl("eglGetProcAddress"));
        return gp ? reinterpret_cast<Fn>(gp("glDiscardFramebufferEXT")) : nullptr;
    }();
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)),
               static_cast<const uint32_t*>(guest_to_host_const(t.get_reg(2))));
}

void hle_glGenVertexArraysOES(GuestThread& t) {
    using Fn = void (*)(int32_t, uint32_t*);
    using GetProc = void* (*)(const char*);
    static Fn fn = []() -> Fn {
        auto gp = reinterpret_cast<GetProc>(sym_egl("eglGetProcAddress"));
        return gp ? reinterpret_cast<Fn>(gp("glGenVertexArraysOES")) : nullptr;
    }();
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)),
               static_cast<uint32_t*>(guest_to_host(t.get_reg(1))));
}

void hle_glBindVertexArrayOES(GuestThread& t) {
    using Fn = void (*)(uint32_t);
    using GetProc = void* (*)(const char*);
    static Fn fn = []() -> Fn {
        auto gp = reinterpret_cast<GetProc>(sym_egl("eglGetProcAddress"));
        return gp ? reinterpret_cast<Fn>(gp("glBindVertexArrayOES")) : nullptr;
    }();
    if (fn) fn(t.get_reg(0));
}

void hle_glDeleteVertexArraysOES(GuestThread& t) {
    using Fn = void (*)(int32_t, const uint32_t*);
    using GetProc = void* (*)(const char*);
    static Fn fn = []() -> Fn {
        auto gp = reinterpret_cast<GetProc>(sym_egl("eglGetProcAddress"));
        return gp ? reinterpret_cast<Fn>(gp("glDeleteVertexArraysOES")) : nullptr;
    }();
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)),
               static_cast<const uint32_t*>(guest_to_host_const(t.get_reg(1))));
}

static inline uint32_t stack_arg_early(GuestThread& t, int idx) {
    return guest_read<uint32_t>(t.get_sp() + static_cast<uint32_t>(idx * 4));
}

static void* get_ext_proc(const char* ext_name, const char* core_fallback = nullptr) {
    using GetProc = void* (*)(const char*);
    static auto gp = reinterpret_cast<GetProc>(sym_egl("eglGetProcAddress"));
    void* f = gp ? gp(ext_name) : nullptr;
    if (!f && core_fallback) f = sym_gl(core_fallback);
    if (!f) f = sym_gl(ext_name);
    return f;
}

// Shadow-buffered map/unmap so guest ARM32 code can read/write mapped GPU buffers inside 32-bit guest RAM
struct MappedBuffer {
    uint32_t guest_buf = 0;
    void*    host_ptr = nullptr;
    uint32_t length = 0;
    uint32_t access = 0;
};
std::mutex g_map_mutex;
std::unordered_map<uint64_t, MappedBuffer> g_mapped_buffers;

uint64_t mapped_buffer_key(uint32_t target) {
    using GetInt = void (*)(uint32_t, int32_t*);
    static auto get_int = reinterpret_cast<GetInt>(sym_gl("glGetIntegerv"));
    uint32_t binding_enum = 0;
    switch (target) {
        case 0x8892u: binding_enum = 0x8894u; break; // GL_ARRAY_BUFFER -> GL_ARRAY_BUFFER_BINDING
        case 0x8893u: binding_enum = 0x8895u; break; // GL_ELEMENT_ARRAY_BUFFER -> GL_ELEMENT_ARRAY_BUFFER_BINDING
        case 0x88EBu: binding_enum = 0x88EDu; break; // GL_PIXEL_PACK_BUFFER -> GL_PIXEL_PACK_BUFFER_BINDING
        case 0x88ECu: binding_enum = 0x88EFu; break; // GL_PIXEL_UNPACK_BUFFER -> GL_PIXEL_UNPACK_BUFFER_BINDING
        case 0x8A11u: binding_enum = 0x8A28u; break; // GL_UNIFORM_BUFFER -> GL_UNIFORM_BUFFER_BINDING
        case 0x8F36u: binding_enum = 0x8F36u; break; // GL_COPY_READ_BUFFER_BINDING
        case 0x8F37u: binding_enum = 0x8F37u; break; // GL_COPY_WRITE_BUFFER_BINDING
        default: break;
    }
    int32_t buf_id = 0;
    if (binding_enum && get_int) get_int(binding_enum, &buf_id);
    return (static_cast<uint64_t>(target) << 32) | static_cast<uint32_t>(buf_id);
}

void hle_glTexStorage2DEXT(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, int32_t, int32_t);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glTexStorage2DEXT", "glTexStorage2D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)));
}

void hle_glTexStorage3DEXT(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, int32_t, int32_t, int32_t);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glTexStorage3DEXT", "glTexStorage3D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)),
               static_cast<int32_t>(stack_arg_early(t, 1)));
}

void hle_glMapBufferOES(GuestThread& t) {
    using Fn = void* (*)(uint32_t, uint32_t);
    using UnmapFn = uint8_t (*)(uint32_t);
    using GetBufParam = void (*)(uint32_t, uint32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glMapBufferOES"));
    static auto unmap_fn = reinterpret_cast<UnmapFn>(get_ext_proc("glUnmapBufferOES", "glUnmapBuffer"));
    static auto get_param = reinterpret_cast<GetBufParam>(sym_gl("glGetBufferParameteriv"));
    uint32_t target = t.get_reg(0);
    uint32_t access = t.get_reg(1);
    int32_t buf_size = 0;
    if (get_param) get_param(target, 0x8764 /* GL_BUFFER_SIZE */, &buf_size);
    void* hp = fn ? fn(target, access) : nullptr;
    if (!hp || buf_size <= 0) {
        if (hp && unmap_fn) unmap_fn(target);
        t.ret_u32(0);
        return;
    }
    uint32_t gbuf = guest_malloc(static_cast<uint32_t>(buf_size));
    if (!gbuf) {
        if (unmap_fn) unmap_fn(target);
        t.ret_u32(0);
        return;
    }
    uint32_t access_bits = 0x0002u;
    if (access == 0x88B8u /* GL_READ_ONLY_OES */) access_bits = 0x0001u;
    else if (access == 0x88B9u /* GL_WRITE_ONLY_OES */) access_bits = 0x0002u;
    else if (access == 0x88BAu /* GL_READ_WRITE_OES */) access_bits = 0x0003u;
    if (access_bits & 0x0001u) {
        std::memcpy(guest_to_host(gbuf), hp, static_cast<size_t>(buf_size));
    }
    uint64_t key = mapped_buffer_key(target);
    {
        std::lock_guard<std::mutex> lock(g_map_mutex);
        auto it = g_mapped_buffers.find(key);
        if (it != g_mapped_buffers.end() && it->second.guest_buf) {
            guest_free(it->second.guest_buf);
        }
        g_mapped_buffers[key] = {gbuf, hp, static_cast<uint32_t>(buf_size), access_bits};
    }
    t.ret_u32(gbuf);
}

void hle_glMapBufferRangeEXT(GuestThread& t) {
    using Fn = void* (*)(uint32_t, intptr_t, intptr_t, uint32_t);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glMapBufferRangeEXT", "glMapBufferRange"));
    uint32_t target = t.get_reg(0);
    int32_t offset = static_cast<int32_t>(t.get_reg(1));
    int32_t length = static_cast<int32_t>(t.get_reg(2));
    uint32_t access = t.get_reg(3);
    void* hp = fn ? fn(target, offset, length, access) : nullptr;
    if (!hp || length <= 0) {
        t.ret_u32(0);
        return;
    }
    uint32_t gbuf = guest_malloc(static_cast<uint32_t>(length));
    if (!gbuf) { t.ret_u32(0); return; }
    if (access & 0x0001u /* GL_MAP_READ_BIT */) {
        std::memcpy(guest_to_host(gbuf), hp, static_cast<size_t>(length));
    }
    uint64_t key = mapped_buffer_key(target);
    {
        std::lock_guard<std::mutex> lock(g_map_mutex);
        auto it = g_mapped_buffers.find(key);
        if (it != g_mapped_buffers.end() && it->second.guest_buf) {
            guest_free(it->second.guest_buf);
        }
        g_mapped_buffers[key] = {gbuf, hp, static_cast<uint32_t>(length), access};
    }
    t.ret_u32(gbuf);
}

void hle_glFlushMappedBufferRangeEXT(GuestThread& t) {
    using Fn = void (*)(uint32_t, intptr_t, intptr_t);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glFlushMappedBufferRangeEXT", "glFlushMappedBufferRange"));
    uint32_t target = t.get_reg(0);
    int32_t offset = static_cast<int32_t>(t.get_reg(1));
    int32_t length = static_cast<int32_t>(t.get_reg(2));
    uint64_t key = mapped_buffer_key(target);
    {
        std::lock_guard<std::mutex> lock(g_map_mutex);
        auto it = g_mapped_buffers.find(key);
        if (it != g_mapped_buffers.end()) {
            const auto& mb = it->second;
            if (mb.host_ptr && mb.guest_buf && offset >= 0 && length > 0 &&
                static_cast<uint32_t>(offset + length) <= mb.length) {
                std::memcpy(static_cast<uint8_t*>(mb.host_ptr) + offset,
                            static_cast<const uint8_t*>(guest_to_host_const(mb.guest_buf)) + offset,
                            static_cast<size_t>(length));
            }
        }
    }
    if (fn) fn(target, offset, length);
}

void hle_glUnmapBufferOES(GuestThread& t) {
    using Fn = uint8_t (*)(uint32_t);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glUnmapBufferOES", "glUnmapBuffer"));
    uint32_t target = t.get_reg(0);
    uint64_t key = mapped_buffer_key(target);
    MappedBuffer mb;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_map_mutex);
        auto it = g_mapped_buffers.find(key);
        if (it != g_mapped_buffers.end()) {
            mb = it->second;
            g_mapped_buffers.erase(it);
            found = true;
        }
    }
    if (found && mb.host_ptr && mb.guest_buf && mb.length) {
        if ((mb.access & 0x0002u /* WRITE_BIT */) && !(mb.access & 0x0010u /* FLUSH_EXPLICIT_BIT */)) {
            std::memcpy(mb.host_ptr, guest_to_host_const(mb.guest_buf), mb.length);
        }
    }
    uint8_t res = fn ? fn(target) : 0;
    if (found && mb.guest_buf) guest_free(mb.guest_buf);
    t.ret_u32(res);
}

void hle_glGetBufferPointervOES(GuestThread& t) {
    uint32_t target = t.get_reg(0);
    uint32_t params_va = t.get_reg(2);
    uint64_t key = mapped_buffer_key(target);
    uint32_t gbuf = 0;
    {
        std::lock_guard<std::mutex> lock(g_map_mutex);
        auto it = g_mapped_buffers.find(key);
        if (it != g_mapped_buffers.end()) gbuf = it->second.guest_buf;
    }
    if (params_va) guest_write<uint32_t>(params_va, gbuf);
}

void hle_glRenderbufferStorageMultisampleEXT(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, int32_t, int32_t);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glRenderbufferStorageMultisampleEXT", "glRenderbufferStorageMultisample"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)));
}

void hle_glFramebufferTexture2DMultisampleEXT(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, uint32_t, uint32_t, int32_t, int32_t);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glFramebufferTexture2DMultisampleEXT"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), t.get_reg(2), t.get_reg(3),
               static_cast<int32_t>(stack_arg_early(t, 0)), static_cast<int32_t>(stack_arg_early(t, 1)));
}

void hle_glBlitFramebufferEXT(GuestThread& t) {
    using Fn = void (*)(int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, uint32_t);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glBlitFramebufferEXT", "glBlitFramebuffer"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<int32_t>(t.get_reg(1)),
               static_cast<int32_t>(t.get_reg(2)), static_cast<int32_t>(t.get_reg(3)),
               static_cast<int32_t>(stack_arg_early(t, 0)), static_cast<int32_t>(stack_arg_early(t, 1)),
               static_cast<int32_t>(stack_arg_early(t, 2)), static_cast<int32_t>(stack_arg_early(t, 3)),
               stack_arg_early(t, 4), stack_arg_early(t, 5));
}

void hle_glTexImage3DOES(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, uint32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glTexImage3DOES", "glTexImage3D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)),
               static_cast<int32_t>(stack_arg_early(t, 1)), static_cast<int32_t>(stack_arg_early(t, 2)),
               stack_arg_early(t, 3), stack_arg_early(t, 4), guest_to_host_const(stack_arg_early(t, 5)));
}

void hle_glTexSubImage3DOES(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, uint32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glTexSubImage3DOES", "glTexSubImage3D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), static_cast<int32_t>(t.get_reg(2)),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)),
               static_cast<int32_t>(stack_arg_early(t, 1)), static_cast<int32_t>(stack_arg_early(t, 2)),
               static_cast<int32_t>(stack_arg_early(t, 3)), stack_arg_early(t, 4),
               stack_arg_early(t, 5), guest_to_host_const(stack_arg_early(t, 6)));
}

void hle_glCompressedTexImage3DOES(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glCompressedTexImage3DOES", "glCompressedTexImage3D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)),
               static_cast<int32_t>(stack_arg_early(t, 1)), static_cast<int32_t>(stack_arg_early(t, 2)),
               static_cast<int32_t>(stack_arg_early(t, 3)), guest_to_host_const(stack_arg_early(t, 4)));
}

void hle_glCompressedTexSubImage3DOES(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, int32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glCompressedTexSubImage3DOES", "glCompressedTexSubImage3D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), static_cast<int32_t>(t.get_reg(2)),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)),
               static_cast<int32_t>(stack_arg_early(t, 1)), static_cast<int32_t>(stack_arg_early(t, 2)),
               static_cast<int32_t>(stack_arg_early(t, 3)), stack_arg_early(t, 4),
               static_cast<int32_t>(stack_arg_early(t, 5)), guest_to_host_const(stack_arg_early(t, 6)));
}

void hle_glDrawBuffers(GuestThread& t) {
    using Fn = void (*)(int32_t, const uint32_t*);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glDrawBuffersNV", "glDrawBuffers"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)),
               static_cast<const uint32_t*>(guest_to_host_const(t.get_reg(1))));
}

void hle_glReadBuffer(GuestThread& t) {
    using Fn = void (*)(uint32_t);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glReadBufferNV", "glReadBuffer"));
    if (fn) fn(t.get_reg(0));
}

void hle_glGenQueriesEXT(GuestThread& t) {
    using Fn = void (*)(int32_t, uint32_t*);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glGenQueriesEXT", "glGenQueries"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<uint32_t*>(guest_to_host(t.get_reg(1))));
}
void hle_glDeleteQueriesEXT(GuestThread& t) {
    using Fn = void (*)(int32_t, const uint32_t*);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glDeleteQueriesEXT", "glDeleteQueries"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<const uint32_t*>(guest_to_host_const(t.get_reg(1))));
}
void hle_glBeginQueryEXT(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glBeginQueryEXT", "glBeginQuery"));
    if (fn) fn(t.get_reg(0), t.get_reg(1));
}
void hle_glEndQueryEXT(GuestThread& t) {
    using Fn = void (*)(uint32_t);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glEndQueryEXT", "glEndQuery"));
    if (fn) fn(t.get_reg(0));
}
void hle_glGetQueryObjectuivEXT(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, uint32_t*);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("glGetQueryObjectuivEXT", "glGetQueryObjectuiv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<uint32_t*>(guest_to_host(t.get_reg(2))));
}

void hle_eglCreateSyncKHR(GuestThread& t) {
    using Fn = void* (*)(void*, uint32_t, const int32_t*);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("eglCreateSyncKHR"));
    void* s = fn ? fn(lookup_egl_ptr(t.get_reg(0)), t.get_reg(1),
                      static_cast<const int32_t*>(guest_to_host_const(t.get_reg(2)))) : nullptr;
    t.ret_u32(intern_egl_ptr(s));
}
void hle_eglDestroySyncKHR(GuestThread& t) {
    using Fn = uint32_t (*)(void*, void*);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("eglDestroySyncKHR"));
    t.ret_u32(fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1))) : 0);
}
void hle_eglClientWaitSyncKHR(GuestThread& t) {
    using Fn = int32_t (*)(void*, void*, int32_t, uint64_t);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("eglClientWaitSyncKHR"));
    uint64_t timeout = guest_read<uint64_t>(t.get_sp());
    t.ret_s32(fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1)),
                      static_cast<int32_t>(t.get_reg(2)), timeout) : 0);
}
void hle_eglGetSyncAttribKHR(GuestThread& t) {
    using Fn = uint32_t (*)(void*, void*, int32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(get_ext_proc("eglGetSyncAttribKHR"));
    t.ret_u32(fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1)),
                      static_cast<int32_t>(t.get_reg(2)), static_cast<int32_t*>(guest_to_host(t.get_reg(3)))) : 0);
}

void hle_eglGetProcAddress(GuestThread& t) {
    const char* name = guest_str(t.get_reg(0));
    if (!name) { t.ret_u32(0); return; }
    uint32_t thunk = find_hle_thunk(name);
    if (thunk) { t.ret_u32(thunk); return; }

#define EXT(sym, fn) if (std::strcmp(name, sym) == 0) { t.ret_u32(register_hle_function(name, fn)); return; }
    EXT("glDiscardFramebufferEXT", hle_glDiscardFramebufferEXT)
    EXT("glGenVertexArraysOES", hle_glGenVertexArraysOES)
    EXT("glBindVertexArrayOES", hle_glBindVertexArrayOES)
    EXT("glDeleteVertexArraysOES", hle_glDeleteVertexArraysOES)
    EXT("glTexStorage2DEXT", hle_glTexStorage2DEXT)
    EXT("glTexStorage3DEXT", hle_glTexStorage3DEXT)
    EXT("glMapBufferOES", hle_glMapBufferOES)
    EXT("glMapBufferRangeEXT", hle_glMapBufferRangeEXT)
    EXT("glFlushMappedBufferRangeEXT", hle_glFlushMappedBufferRangeEXT)
    EXT("glUnmapBufferOES", hle_glUnmapBufferOES)
    EXT("glGetBufferPointervOES", hle_glGetBufferPointervOES)
    EXT("glRenderbufferStorageMultisampleEXT", hle_glRenderbufferStorageMultisampleEXT)
    EXT("glFramebufferTexture2DMultisampleEXT", hle_glFramebufferTexture2DMultisampleEXT)
    EXT("glBlitFramebufferEXT", hle_glBlitFramebufferEXT)
    EXT("glTexImage3DOES", hle_glTexImage3DOES)
    EXT("glTexSubImage3DOES", hle_glTexSubImage3DOES)
    EXT("glCompressedTexImage3DOES", hle_glCompressedTexImage3DOES)
    EXT("glCompressedTexSubImage3DOES", hle_glCompressedTexSubImage3DOES)
    EXT("glDrawBuffersNV", hle_glDrawBuffers)
    EXT("glDrawBuffersARB", hle_glDrawBuffers)
    EXT("glReadBufferNV", hle_glReadBuffer)
    EXT("glGenQueriesEXT", hle_glGenQueriesEXT)
    EXT("glDeleteQueriesEXT", hle_glDeleteQueriesEXT)
    EXT("glBeginQueryEXT", hle_glBeginQueryEXT)
    EXT("glEndQueryEXT", hle_glEndQueryEXT)
    EXT("glGetQueryObjectuivEXT", hle_glGetQueryObjectuivEXT)
    EXT("eglCreateSyncKHR", hle_eglCreateSyncKHR)
    EXT("eglDestroySyncKHR", hle_eglDestroySyncKHR)
    EXT("eglClientWaitSyncKHR", hle_eglClientWaitSyncKHR)
    EXT("eglGetSyncAttribKHR", hle_eglGetSyncAttribKHR)
#undef EXT

    LOGI("eglGetProcAddress(%s) -> 0", name);
    t.ret_u32(0);
}

// ---------- GLESv2 ----------
#define GL_FN0(name, ret_t) \
    static void hle_##name(GuestThread& t) { \
        using Fn = ret_t (*)(); \
        static auto fn = reinterpret_cast<Fn>(sym_gl(#name)); \
        if (fn) t.ret_u32(static_cast<uint32_t>(fn())); else t.ret_u32(0); \
    }

#define GL_VOID0(name) \
    static void hle_##name(GuestThread&) { \
        using Fn = void (*)(); \
        static auto fn = reinterpret_cast<Fn>(sym_gl(#name)); \
        if (fn) fn(); \
    }

#define GL_VOID1(name, T0) \
    static void hle_##name(GuestThread& t) { \
        using Fn = void (*)(T0); \
        static auto fn = reinterpret_cast<Fn>(sym_gl(#name)); \
        if (fn) fn(static_cast<T0>(t.get_reg(0))); \
    }

#define GL_VOID2(name, T0, T1) \
    static void hle_##name(GuestThread& t) { \
        using Fn = void (*)(T0, T1); \
        static auto fn = reinterpret_cast<Fn>(sym_gl(#name)); \
        if (fn) fn(static_cast<T0>(t.get_reg(0)), static_cast<T1>(t.get_reg(1))); \
    }

#define GL_VOID3(name, T0, T1, T2) \
    static void hle_##name(GuestThread& t) { \
        using Fn = void (*)(T0, T1, T2); \
        static auto fn = reinterpret_cast<Fn>(sym_gl(#name)); \
        if (fn) fn(static_cast<T0>(t.get_reg(0)), static_cast<T1>(t.get_reg(1)), static_cast<T2>(t.get_reg(2))); \
    }

#define GL_VOID4(name, T0, T1, T2, T3) \
    static void hle_##name(GuestThread& t) { \
        using Fn = void (*)(T0, T1, T2, T3); \
        static auto fn = reinterpret_cast<Fn>(sym_gl(#name)); \
        if (fn) fn(static_cast<T0>(t.get_reg(0)), static_cast<T1>(t.get_reg(1)), static_cast<T2>(t.get_reg(2)), static_cast<T3>(t.get_reg(3))); \
    }

GL_VOID1(glActiveTexture, uint32_t)
GL_VOID2(glAttachShader, uint32_t, uint32_t)
GL_VOID2(glBindBuffer, uint32_t, uint32_t)
GL_VOID2(glBindFramebuffer, uint32_t, uint32_t)
GL_VOID2(glBindRenderbuffer, uint32_t, uint32_t)
GL_VOID2(glBindTexture, uint32_t, uint32_t)
GL_VOID1(glBlendEquation, uint32_t)
GL_VOID2(glBlendFunc, uint32_t, uint32_t)
GL_VOID1(glClear, uint32_t)
GL_VOID1(glClearStencil, int32_t)
GL_VOID4(glColorMask, uint8_t, uint8_t, uint8_t, uint8_t)
GL_VOID1(glCompileShader, uint32_t)
GL_VOID1(glCullFace, uint32_t)
GL_VOID1(glDeleteProgram, uint32_t)
GL_VOID1(glDeleteShader, uint32_t)
GL_VOID1(glDepthFunc, uint32_t)
GL_VOID1(glDepthMask, uint8_t)
GL_VOID1(glDisable, uint32_t)
GL_VOID1(glDisableVertexAttribArray, uint32_t)
GL_VOID3(glDrawArrays, uint32_t, int32_t, int32_t)
GL_VOID1(glEnable, uint32_t)
GL_VOID1(glEnableVertexAttribArray, uint32_t)
GL_VOID0(glFinish)
GL_VOID0(glFlush)
GL_VOID4(glFramebufferRenderbuffer, uint32_t, uint32_t, uint32_t, uint32_t)
GL_VOID1(glFrontFace, uint32_t)
GL_VOID1(glGenerateMipmap, uint32_t)
GL_VOID1(glLinkProgram, uint32_t)
GL_VOID2(glPixelStorei, uint32_t, int32_t)
GL_VOID4(glRenderbufferStorage, uint32_t, uint32_t, int32_t, int32_t)
GL_VOID4(glScissor, int32_t, int32_t, int32_t, int32_t)
GL_VOID3(glStencilFunc, uint32_t, int32_t, uint32_t)
GL_VOID1(glStencilMask, uint32_t)
GL_VOID3(glStencilOp, uint32_t, uint32_t, uint32_t)
GL_VOID3(glTexParameteri, uint32_t, uint32_t, int32_t)
GL_VOID2(glUniform1i, int32_t, int32_t)
GL_VOID1(glUseProgram, uint32_t)
GL_VOID4(glViewport, int32_t, int32_t, int32_t, int32_t)

GL_FN0(glCreateProgram, uint32_t)
GL_FN0(glGetError, uint32_t)

static void hle_glBlendColor(GuestThread& t) {
    using Fn = void (*)(float, float, float, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glBlendColor"));
    if (fn) fn(u32_to_f32(t.get_reg(0)), u32_to_f32(t.get_reg(1)), u32_to_f32(t.get_reg(2)), u32_to_f32(t.get_reg(3)));
}
static void hle_glClearColor(GuestThread& t) {
    using Fn = void (*)(float, float, float, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glClearColor"));
    if (fn) fn(u32_to_f32(t.get_reg(0)), u32_to_f32(t.get_reg(1)), u32_to_f32(t.get_reg(2)), u32_to_f32(t.get_reg(3)));
}
static void hle_glClearDepthf(GuestThread& t) {
    using Fn = void (*)(float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glClearDepthf"));
    if (fn) fn(u32_to_f32(t.get_reg(0)));
}
static void hle_glDepthRangef(GuestThread& t) {
    using Fn = void (*)(float, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glDepthRangef"));
    if (fn) fn(u32_to_f32(t.get_reg(0)), u32_to_f32(t.get_reg(1)));
}
static void hle_glLineWidth(GuestThread& t) {
    using Fn = void (*)(float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glLineWidth"));
    if (fn) fn(u32_to_f32(t.get_reg(0)));
}
static void hle_glPolygonOffset(GuestThread& t) {
    using Fn = void (*)(float, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glPolygonOffset"));
    if (fn) fn(u32_to_f32(t.get_reg(0)), u32_to_f32(t.get_reg(1)));
}
static void hle_glSampleCoverage(GuestThread& t) {
    using Fn = void (*)(float, uint8_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glSampleCoverage"));
    if (fn) fn(u32_to_f32(t.get_reg(0)), static_cast<uint8_t>(t.get_reg(1)));
}
static void hle_glTexParameterf(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glTexParameterf"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), u32_to_f32(t.get_reg(2)));
}
static void hle_glUniform1f(GuestThread& t) {
    using Fn = void (*)(int32_t, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glUniform1f"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), u32_to_f32(t.get_reg(1)));
}
static void hle_glVertexAttrib4f(GuestThread& t) {
    using Fn = void (*)(uint32_t, float, float, float, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glVertexAttrib4f"));
    if (fn) fn(t.get_reg(0), u32_to_f32(t.get_reg(1)), u32_to_f32(t.get_reg(2)),
               u32_to_f32(t.get_reg(3)), u32_to_f32(stack_arg(t, 0)));
}

static void hle_glCreateShader(GuestThread& t) {
    using Fn = uint32_t (*)(uint32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glCreateShader"));
    t.ret_u32(fn ? fn(t.get_reg(0)) : 0);
}
static void hle_glCheckFramebufferStatus(GuestThread& t) {
    using Fn = uint32_t (*)(uint32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glCheckFramebufferStatus"));
    t.ret_u32(fn ? fn(t.get_reg(0)) : 0);
}

static void hle_glBufferData(GuestThread& t) {
    using Fn = void (*)(uint32_t, intptr_t, const void*, uint32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glBufferData"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)),
               guest_to_host_const(t.get_reg(2)), t.get_reg(3));
}
static void hle_glBufferSubData(GuestThread& t) {
    using Fn = void (*)(uint32_t, intptr_t, intptr_t, const void*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glBufferSubData"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)),
               static_cast<int32_t>(t.get_reg(2)), guest_to_host_const(t.get_reg(3)));
}

#define GL_GEN_DEL(name) \
    static void hle_##name(GuestThread& t) { \
        using Fn = void (*)(int32_t, uint32_t*); \
        static auto fn = reinterpret_cast<Fn>(sym_gl(#name)); \
        if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<uint32_t*>(guest_to_host(t.get_reg(1)))); \
    }

GL_GEN_DEL(glGenBuffers)
GL_GEN_DEL(glGenFramebuffers)
GL_GEN_DEL(glGenRenderbuffers)
GL_GEN_DEL(glGenTextures)
static void hle_glDeleteBuffers(GuestThread& t) {
    using Fn = void (*)(int32_t, const uint32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glDeleteBuffers"));
    int32_t n = static_cast<int32_t>(t.get_reg(0));
    const uint32_t* ids = static_cast<const uint32_t*>(guest_to_host_const(t.get_reg(1)));
    if (n > 0 && ids) {
        std::lock_guard<std::mutex> lock(g_map_mutex);
        for (int32_t i = 0; i < n; ++i) {
            uint32_t bid = ids[i];
            if (!bid) continue;
            for (auto it = g_mapped_buffers.begin(); it != g_mapped_buffers.end(); ) {
                if (static_cast<uint32_t>(it->first & 0xFFFFFFFFu) == bid) {
                    if (it->second.guest_buf) guest_free(it->second.guest_buf);
                    it = g_mapped_buffers.erase(it);
                } else {
                    ++it;
                }
            }
        }
    }
    if (fn) fn(n, ids);
}
GL_GEN_DEL(glDeleteFramebuffers)
GL_GEN_DEL(glDeleteRenderbuffers)
GL_GEN_DEL(glDeleteTextures)

static void hle_glGetFloatv(GuestThread& t) {
    using Fn = void (*)(uint32_t, float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetFloatv"));
    if (fn) fn(t.get_reg(0), static_cast<float*>(guest_to_host(t.get_reg(1))));
}
static void hle_glGetIntegerv(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetIntegerv"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t*>(guest_to_host(t.get_reg(1))));
}
static void hle_glGetProgramiv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetProgramiv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<int32_t*>(guest_to_host(t.get_reg(2))));
}
static void hle_glGetShaderiv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetShaderiv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<int32_t*>(guest_to_host(t.get_reg(2))));
}
static void hle_glGetProgramInfoLog(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, int32_t*, char*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetProgramInfoLog"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)),
               static_cast<int32_t*>(guest_to_host(t.get_reg(2))), guest_str_mut(t.get_reg(3)));
}
static void hle_glGetShaderInfoLog(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, int32_t*, char*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetShaderInfoLog"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)),
               static_cast<int32_t*>(guest_to_host(t.get_reg(2))), guest_str_mut(t.get_reg(3)));
}
static void hle_glGetShaderSource(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, int32_t*, char*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetShaderSource"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)),
               static_cast<int32_t*>(guest_to_host(t.get_reg(2))), guest_str_mut(t.get_reg(3)));
}
static void hle_glGetActiveAttrib(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, int32_t, int32_t*, int32_t*, uint32_t*, char*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetActiveAttrib"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<int32_t>(t.get_reg(2)),
               static_cast<int32_t*>(guest_to_host(t.get_reg(3))),
               static_cast<int32_t*>(guest_to_host(stack_arg(t, 0))),
               static_cast<uint32_t*>(guest_to_host(stack_arg(t, 1))),
               guest_str_mut(stack_arg(t, 2)));
}
static void hle_glGetActiveUniform(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, int32_t, int32_t*, int32_t*, uint32_t*, char*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetActiveUniform"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<int32_t>(t.get_reg(2)),
               static_cast<int32_t*>(guest_to_host(t.get_reg(3))),
               static_cast<int32_t*>(guest_to_host(stack_arg(t, 0))),
               static_cast<uint32_t*>(guest_to_host(stack_arg(t, 1))),
               guest_str_mut(stack_arg(t, 2)));
}
static void hle_glGetAttribLocation(GuestThread& t) {
    using Fn = int32_t (*)(uint32_t, const char*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetAttribLocation"));
    t.ret_s32(fn ? fn(t.get_reg(0), guest_str(t.get_reg(1))) : -1);
}
static void hle_glGetUniformLocation(GuestThread& t) {
    using Fn = int32_t (*)(uint32_t, const char*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetUniformLocation"));
    t.ret_s32(fn ? fn(t.get_reg(0), guest_str(t.get_reg(1))) : -1);
}
static void hle_glGetString(GuestThread& t) {
    using Fn = const char* (*)(uint32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetString"));
    uint32_t name = t.get_reg(0);
    {
        std::lock_guard<std::mutex> lock(g_glstr_mutex);
        auto it = g_glstr_cache.find(name);
        if (it != g_glstr_cache.end()) {
            t.ret_u32(it->second);
            return;
        }
    }
    const char* s = fn ? fn(name) : nullptr;
    uint32_t gs = guest_intern_string(s);
    if (gs) {
        std::lock_guard<std::mutex> lock(g_glstr_mutex);
        g_glstr_cache[name] = gs;
    }
    t.ret_u32(gs);
}

static void hle_glShaderSource(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, const char* const*, const int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glShaderSource"));
    if (!fn) return;
    uint32_t shader = t.get_reg(0);
    int32_t count = static_cast<int32_t>(t.get_reg(1));
    uint32_t strs32_va = t.get_reg(2);
    uint32_t lens32_va = t.get_reg(3);
    if (count <= 0 || count > 4096) return;
    std::vector<const char*> ptrs(count);
    const uint32_t* strs32 = static_cast<const uint32_t*>(guest_to_host_const(strs32_va));
    for (int32_t i = 0; i < count; ++i) {
        ptrs[i] = guest_str(strs32[i]);
    }
    fn(shader, count, ptrs.data(), static_cast<const int32_t*>(guest_to_host_const(lens32_va)));
}

static void hle_glVertexAttribPointer(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, uint8_t, int32_t, const void*);
    using GetInt = void (*)(uint32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glVertexAttribPointer"));
    static auto get_int = reinterpret_cast<GetInt>(sym_gl("glGetIntegerv"));
    if (!fn) return;
    int32_t vbo = 0;
    if (get_int) get_int(0x8894 /* GL_ARRAY_BUFFER_BINDING */, &vbo);
    uint32_t ptr32 = stack_arg(t, 1);
    const void* host_ptr = (vbo != 0) ? reinterpret_cast<const void*>(static_cast<uintptr_t>(ptr32))
                                      : guest_to_host_const(ptr32);
    fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
       static_cast<uint8_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg(t, 0)), host_ptr);
}

static void hle_glDrawElements(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, const void*);
    using GetInt = void (*)(uint32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glDrawElements"));
    static auto get_int = reinterpret_cast<GetInt>(sym_gl("glGetIntegerv"));
    if (!fn) return;
    int32_t ebo = 0;
    if (get_int) get_int(0x8895 /* GL_ELEMENT_ARRAY_BUFFER_BINDING */, &ebo);
    uint32_t idx32 = t.get_reg(3);
    const void* host_idx = (ebo != 0) ? reinterpret_cast<const void*>(static_cast<uintptr_t>(idx32))
                                      : guest_to_host_const(idx32);
    fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2), host_idx);
}

static void hle_glFramebufferTexture2D(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, uint32_t, uint32_t, int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glFramebufferTexture2D"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), t.get_reg(2), t.get_reg(3), static_cast<int32_t>(stack_arg(t, 0)));
}

static void hle_glTexImage2D(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, uint32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glTexImage2D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), static_cast<int32_t>(t.get_reg(2)),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg(t, 0)),
               static_cast<int32_t>(stack_arg(t, 1)), stack_arg(t, 2), stack_arg(t, 3),
               guest_to_host_const(stack_arg(t, 4)));
}

static void hle_glTexSubImage2D(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, uint32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glTexSubImage2D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), static_cast<int32_t>(t.get_reg(2)),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg(t, 0)),
               static_cast<int32_t>(stack_arg(t, 1)), stack_arg(t, 2), stack_arg(t, 3),
               guest_to_host_const(stack_arg(t, 4)));
}

static void hle_glCompressedTexImage2D(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, int32_t, int32_t, int32_t, int32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glCompressedTexImage2D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg(t, 0)),
               static_cast<int32_t>(stack_arg(t, 1)), static_cast<int32_t>(stack_arg(t, 2)),
               guest_to_host_const(stack_arg(t, 3)));
}

static void hle_glCompressedTexSubImage2D(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, int32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glCompressedTexSubImage2D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), static_cast<int32_t>(t.get_reg(2)),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg(t, 0)),
               static_cast<int32_t>(stack_arg(t, 1)), stack_arg(t, 2),
               static_cast<int32_t>(stack_arg(t, 3)), guest_to_host_const(stack_arg(t, 4)));
}

static void hle_glCopyTexSubImage2D(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glCopyTexSubImage2D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), static_cast<int32_t>(t.get_reg(2)),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg(t, 0)),
               static_cast<int32_t>(stack_arg(t, 1)), static_cast<int32_t>(stack_arg(t, 2)),
               static_cast<int32_t>(stack_arg(t, 3)));
}

static void hle_glReadPixels(GuestThread& t) {
    using Fn = void (*)(int32_t, int32_t, int32_t, int32_t, uint32_t, uint32_t, void*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glReadPixels"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<int32_t>(t.get_reg(1)),
               static_cast<int32_t>(t.get_reg(2)), static_cast<int32_t>(t.get_reg(3)),
               stack_arg(t, 0), stack_arg(t, 1), guest_to_host(stack_arg(t, 2)));
}

#define GL_UNIFORM_V(name, elem_t) \
    static void hle_##name(GuestThread& t) { \
        using Fn = void (*)(int32_t, int32_t, const elem_t*); \
        static auto fn = reinterpret_cast<Fn>(sym_gl(#name)); \
        if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<int32_t>(t.get_reg(1)), \
                   static_cast<const elem_t*>(guest_to_host_const(t.get_reg(2)))); \
    }

GL_UNIFORM_V(glUniform1fv, float)
GL_UNIFORM_V(glUniform1iv, int32_t)
GL_UNIFORM_V(glUniform2fv, float)
GL_UNIFORM_V(glUniform2iv, int32_t)
GL_UNIFORM_V(glUniform3fv, float)
GL_UNIFORM_V(glUniform3iv, int32_t)
GL_UNIFORM_V(glUniform4fv, float)
GL_UNIFORM_V(glUniform4iv, int32_t)

#define GL_UNIFORM_M(name) \
    static void hle_##name(GuestThread& t) { \
        using Fn = void (*)(int32_t, int32_t, uint8_t, const float*); \
        static auto fn = reinterpret_cast<Fn>(sym_gl(#name)); \
        if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<int32_t>(t.get_reg(1)), \
                   static_cast<uint8_t>(t.get_reg(2)), static_cast<const float*>(guest_to_host_const(t.get_reg(3)))); \
    }

GL_UNIFORM_M(glUniformMatrix2fv)
GL_UNIFORM_M(glUniformMatrix3fv)
GL_UNIFORM_M(glUniformMatrix4fv)

} // namespace

void register_hle_gles() {
#define REG(fn) register_hle_function(#fn, hle_##fn)
    REG(eglGetCurrentDisplay);
    REG(eglGetCurrentSurface);
    REG(eglGetProcAddress);
    REG(eglSwapBuffers);

    REG(glActiveTexture);
    REG(glAttachShader);
    REG(glBindBuffer);
    REG(glBindFramebuffer);
    REG(glBindRenderbuffer);
    REG(glBindTexture);
    REG(glBlendColor);
    REG(glBlendEquation);
    REG(glBlendFunc);
    REG(glBufferData);
    REG(glBufferSubData);
    REG(glCheckFramebufferStatus);
    REG(glClear);
    REG(glClearColor);
    REG(glClearDepthf);
    REG(glClearStencil);
    REG(glColorMask);
    REG(glCompileShader);
    REG(glCompressedTexImage2D);
    REG(glCompressedTexSubImage2D);
    REG(glCopyTexSubImage2D);
    REG(glCreateProgram);
    REG(glCreateShader);
    REG(glCullFace);
    REG(glDeleteBuffers);
    REG(glDeleteFramebuffers);
    REG(glDeleteProgram);
    REG(glDeleteRenderbuffers);
    REG(glDeleteShader);
    REG(glDeleteTextures);
    REG(glDepthFunc);
    REG(glDepthMask);
    REG(glDepthRangef);
    REG(glDisable);
    REG(glDisableVertexAttribArray);
    REG(glDrawArrays);
    REG(glDrawElements);
    REG(glEnable);
    REG(glEnableVertexAttribArray);
    REG(glFinish);
    REG(glFlush);
    REG(glFramebufferRenderbuffer);
    REG(glFramebufferTexture2D);
    REG(glFrontFace);
    REG(glGenBuffers);
    REG(glGenFramebuffers);
    REG(glGenRenderbuffers);
    REG(glGenTextures);
    REG(glGenerateMipmap);
    REG(glGetActiveAttrib);
    REG(glGetActiveUniform);
    REG(glGetAttribLocation);
    REG(glGetError);
    REG(glGetFloatv);
    REG(glGetIntegerv);
    REG(glGetProgramInfoLog);
    REG(glGetProgramiv);
    REG(glGetShaderInfoLog);
    REG(glGetShaderSource);
    REG(glGetShaderiv);
    REG(glGetString);
    REG(glGetUniformLocation);
    REG(glLineWidth);
    REG(glLinkProgram);
    REG(glPixelStorei);
    REG(glPolygonOffset);
    REG(glReadPixels);
    REG(glRenderbufferStorage);
    REG(glSampleCoverage);
    REG(glScissor);
    REG(glShaderSource);
    REG(glStencilFunc);
    REG(glStencilMask);
    REG(glStencilOp);
    REG(glTexImage2D);
    REG(glTexParameterf);
    REG(glTexParameteri);
    REG(glTexSubImage2D);
    REG(glUniform1f);
    REG(glUniform1fv);
    REG(glUniform1i);
    REG(glUniform1iv);
    REG(glUniform2fv);
    REG(glUniform2iv);
    REG(glUniform3fv);
    REG(glUniform3iv);
    REG(glUniform4fv);
    REG(glUniform4iv);
    REG(glUniformMatrix2fv);
    REG(glUniformMatrix3fv);
    REG(glUniformMatrix4fv);
    REG(glUseProgram);
    REG(glVertexAttrib4f);
    REG(glVertexAttribPointer);
    REG(glViewport);
#undef REG
}

} // namespace tinydroid32
