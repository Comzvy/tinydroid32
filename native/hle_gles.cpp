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

void* g_libgles1 = nullptr;
void* g_libgles2 = nullptr;
void* g_libgles3 = nullptr;
void* g_libegl = nullptr;

inline void* sym_gl1(const char* name) {
    if (!g_libgles1) g_libgles1 = dlopen("libGLESv1_CM.so", RTLD_NOW);
    return g_libgles1 ? dlsym(g_libgles1, name) : nullptr;
}

inline void* sym_gl(const char* name) {
    if (!g_libgles2) g_libgles2 = dlopen("libGLESv2.so", RTLD_NOW);
    return g_libgles2 ? dlsym(g_libgles2, name) : nullptr;
}

inline void* sym_gl3(const char* name) {
    if (!g_libgles3) g_libgles3 = dlopen("libGLESv3.so", RTLD_NOW);
    return g_libgles3 ? dlsym(g_libgles3, name) : nullptr;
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

// 64-bit <-> 32-bit opaque handle table for EGLDisplay / EGLSurface / EGLContext / EGLConfig
inline uint32_t intern_egl_ptr(void* p) { return intern_opaque_handle(p); }
inline void* lookup_egl_ptr(uint32_t h) { return lookup_opaque_handle(h); }

// Per-context GLES version, extension string, and interned glGetString cache
struct ContextCaps {
    int major_version = 2;
    std::string extensions;
    std::unordered_map<uint32_t, uint32_t> interned_strings;
    bool initialized = false;
};

std::mutex g_ctx_caps_mutex;
std::unordered_map<void*, ContextCaps> g_ctx_caps;

inline void* current_egl_context() {
    using Fn = void* (*)();
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglGetCurrentContext"));
    return fn ? fn() : nullptr;
}

int parse_gles_major_version(const char* ver) {
    if (!ver) return 2;
    const char* p = std::strstr(ver, "OpenGL ES ");
    if (p) {
        p += 10;
        if (*p >= '1' && *p <= '9') return *p - '0';
    }
    if (std::strstr(ver, "OpenGL ES-CM")) return 1;
    return 2;
}

ContextCaps get_current_context_caps() {
    void* ctx = current_egl_context();
    {
        std::lock_guard<std::mutex> lock(g_ctx_caps_mutex);
        auto it = g_ctx_caps.find(ctx);
        if (it != g_ctx_caps.end() && it->second.initialized) {
            return it->second;
        }
    }
    using GetStrFn = const char* (*)(uint32_t);
    static auto get_str = reinterpret_cast<GetStrFn>(sym_gl("glGetString"));
    ContextCaps caps;
    if (get_str && ctx) {
        const char* ver = get_str(0x1F02u /* GL_VERSION */);
        const char* exts = get_str(0x1F03u /* GL_EXTENSIONS */);
        caps.major_version = parse_gles_major_version(ver);
        if (exts) {
            caps.extensions.reserve(std::strlen(exts) + 2);
            caps.extensions.push_back(' ');
            caps.extensions.append(exts);
            caps.extensions.push_back(' ');
        }
        caps.initialized = true;
        std::lock_guard<std::mutex> lock(g_ctx_caps_mutex);
        auto& dst = g_ctx_caps[ctx];
        dst.major_version = caps.major_version;
        dst.extensions = caps.extensions;
        dst.initialized = true;
    }
    return caps;
}

inline bool context_has_ext(const ContextCaps& caps, const char* ext_token) {
    if (!ext_token || caps.extensions.empty()) return false;
    std::string needle;
    needle.reserve(std::strlen(ext_token) + 2);
    needle.assign(" ");
    needle.append(ext_token);
    needle.push_back(' ');
    return caps.extensions.find(needle) != std::string::npos;
}

inline const void* resolve_pixel_ptr_const(uint32_t ptr32, uint32_t pbo_binding_enum) {
    ContextCaps caps = get_current_context_caps();
    if (caps.major_version >= 3) {
        using GetInt = void (*)(uint32_t, int32_t*);
        static auto get_int = reinterpret_cast<GetInt>(sym_gl("glGetIntegerv"));
        int32_t pbo = 0;
        if (get_int) get_int(pbo_binding_enum, &pbo);
        if (pbo != 0) return reinterpret_cast<const void*>(static_cast<uintptr_t>(ptr32));
    }
    return guest_to_host_const(ptr32);
}

inline void* resolve_pixel_ptr_mut(uint32_t ptr32, uint32_t pbo_binding_enum) {
    ContextCaps caps = get_current_context_caps();
    if (caps.major_version >= 3) {
        using GetInt = void (*)(uint32_t, int32_t*);
        static auto get_int = reinterpret_cast<GetInt>(sym_gl("glGetIntegerv"));
        int32_t pbo = 0;
        if (get_int) get_int(pbo_binding_enum, &pbo);
        if (pbo != 0) return reinterpret_cast<void*>(static_cast<uintptr_t>(ptr32));
    }
    return guest_to_host(ptr32);
}

// Stack argument helper (index 0 = first stack arg, i.e. 5th word arg)
inline uint32_t stack_arg(GuestThread& t, int idx) {
    return guest_read<uint32_t>(t.get_sp() + static_cast<uint32_t>(idx * 4));
}

// ---------- EGL ----------
void hle_eglGetDisplay(GuestThread& t) {
    using Fn = void* (*)(uintptr_t);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglGetDisplay"));
    uint32_t disp_id = t.get_reg(0);
    void* native_disp = lookup_egl_ptr(disp_id);
    uintptr_t arg = native_disp ? reinterpret_cast<uintptr_t>(native_disp) : static_cast<uintptr_t>(disp_id);
    t.ret_u32(fn ? intern_egl_ptr(fn(arg)) : 0);
}

void hle_eglInitialize(GuestThread& t) {
    using Fn = uint32_t (*)(void*, int32_t*, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglInitialize"));
    t.ret_u32(fn ? fn(lookup_egl_ptr(t.get_reg(0)),
                      static_cast<int32_t*>(guest_to_host(t.get_reg(1))),
                      static_cast<int32_t*>(guest_to_host(t.get_reg(2)))) : 0);
}

void hle_eglTerminate(GuestThread& t) {
    using Fn = uint32_t (*)(void*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglTerminate"));
    t.ret_u32(fn ? fn(lookup_egl_ptr(t.get_reg(0))) : 0);
}

void hle_eglBindAPI(GuestThread& t) {
    using Fn = uint32_t (*)(uint32_t);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglBindAPI"));
    t.ret_u32(fn ? fn(t.get_reg(0)) : 0);
}

void hle_eglQueryAPI(GuestThread& t) {
    using Fn = uint32_t (*)();
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglQueryAPI"));
    t.ret_u32(fn ? fn() : 0x30A0u);
}

void hle_eglGetError(GuestThread& t) {
    using Fn = int32_t (*)();
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglGetError"));
    t.ret_s32(fn ? fn() : 0x3000);
}

void hle_eglQueryString(GuestThread& t) {
    using Fn = const char* (*)(void*, int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglQueryString"));
    const char* s = fn ? fn(lookup_egl_ptr(t.get_reg(0)), static_cast<int32_t>(t.get_reg(1))) : nullptr;
    t.ret_u32(guest_intern_string(s));
}

void hle_eglGetConfigs(GuestThread& t) {
    using Fn = uint32_t (*)(void*, void**, int32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglGetConfigs"));
    void* dpy = lookup_egl_ptr(t.get_reg(0));
    uint32_t configs_va = t.get_reg(1);
    int32_t config_size = static_cast<int32_t>(t.get_reg(2));
    int32_t* num_config = static_cast<int32_t*>(guest_to_host(t.get_reg(3)));
    if (!fn) { t.ret_u32(0); return; }
    if (!configs_va || config_size <= 0) {
        t.ret_u32(fn(dpy, nullptr, 0, num_config));
        return;
    }
    std::vector<void*> host_cfgs(static_cast<size_t>(config_size), nullptr);
    int32_t count = 0;
    uint32_t ok = fn(dpy, host_cfgs.data(), config_size, &count);
    if (num_config) *num_config = count;
    if (ok) {
        uint32_t* out32 = static_cast<uint32_t*>(guest_to_host(configs_va));
        int32_t n = std::min(count, config_size);
        for (int32_t i = 0; i < n; ++i) out32[i] = intern_egl_ptr(host_cfgs[i]);
    }
    t.ret_u32(ok);
}

void hle_eglChooseConfig(GuestThread& t) {
    using Fn = uint32_t (*)(void*, const int32_t*, void**, int32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglChooseConfig"));
    void* dpy = lookup_egl_ptr(t.get_reg(0));
    const int32_t* attrib = static_cast<const int32_t*>(guest_to_host_const(t.get_reg(1)));
    uint32_t configs_va = t.get_reg(2);
    int32_t config_size = static_cast<int32_t>(t.get_reg(3));
    int32_t* num_config = static_cast<int32_t*>(guest_to_host(stack_arg(t, 0)));
    if (!fn) { t.ret_u32(0); return; }
    if (!configs_va || config_size <= 0) {
        t.ret_u32(fn(dpy, attrib, nullptr, 0, num_config));
        return;
    }
    std::vector<void*> host_cfgs(static_cast<size_t>(config_size), nullptr);
    int32_t count = 0;
    uint32_t ok = fn(dpy, attrib, host_cfgs.data(), config_size, &count);
    if (num_config) *num_config = count;
    if (ok) {
        uint32_t* out32 = static_cast<uint32_t*>(guest_to_host(configs_va));
        int32_t n = std::min(count, config_size);
        for (int32_t i = 0; i < n; ++i) out32[i] = intern_egl_ptr(host_cfgs[i]);
    }
    t.ret_u32(ok);
}

void hle_eglGetConfigAttrib(GuestThread& t) {
    using Fn = uint32_t (*)(void*, void*, int32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglGetConfigAttrib"));
    t.ret_u32(fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1)),
                      static_cast<int32_t>(t.get_reg(2)), static_cast<int32_t*>(guest_to_host(t.get_reg(3)))) : 0);
}

void hle_eglCreateWindowSurface(GuestThread& t) {
    using Fn = void* (*)(void*, void*, void*, const int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglCreateWindowSurface"));
    void* s = fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1)),
                      lookup_egl_ptr(t.get_reg(2)),
                      static_cast<const int32_t*>(guest_to_host_const(t.get_reg(3)))) : nullptr;
    t.ret_u32(intern_egl_ptr(s));
}

void hle_eglCreatePbufferSurface(GuestThread& t) {
    using Fn = void* (*)(void*, void*, const int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglCreatePbufferSurface"));
    void* s = fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1)),
                      static_cast<const int32_t*>(guest_to_host_const(t.get_reg(2)))) : nullptr;
    t.ret_u32(intern_egl_ptr(s));
}

void hle_eglCreateContext(GuestThread& t) {
    using Fn = void* (*)(void*, void*, void*, const int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglCreateContext"));
    void* c = fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1)),
                      lookup_egl_ptr(t.get_reg(2)),
                      static_cast<const int32_t*>(guest_to_host_const(t.get_reg(3)))) : nullptr;
    t.ret_u32(intern_egl_ptr(c));
}

void hle_eglMakeCurrent(GuestThread& t) {
    using Fn = uint32_t (*)(void*, void*, void*, void*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglMakeCurrent"));
    t.ret_u32(fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1)),
                      lookup_egl_ptr(t.get_reg(2)), lookup_egl_ptr(t.get_reg(3))) : 0);
}

void hle_eglDestroyContext(GuestThread& t) {
    using Fn = uint32_t (*)(void*, void*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglDestroyContext"));
    void* dpy = lookup_egl_ptr(t.get_reg(0));
    void* ctx = lookup_egl_ptr(t.get_reg(1));
    if (ctx) {
        std::lock_guard<std::mutex> lock(g_ctx_caps_mutex);
        g_ctx_caps.erase(ctx);
    }
    t.ret_u32(fn ? fn(dpy, ctx) : 0);
}

void hle_eglDestroySurface(GuestThread& t) {
    using Fn = uint32_t (*)(void*, void*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglDestroySurface"));
    t.ret_u32(fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1))) : 0);
}

void hle_eglQueryContext(GuestThread& t) {
    using Fn = uint32_t (*)(void*, void*, int32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglQueryContext"));
    t.ret_u32(fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1)),
                      static_cast<int32_t>(t.get_reg(2)), static_cast<int32_t*>(guest_to_host(t.get_reg(3)))) : 0);
}

void hle_eglQuerySurface(GuestThread& t) {
    using Fn = uint32_t (*)(void*, void*, int32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglQuerySurface"));
    t.ret_u32(fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1)),
                      static_cast<int32_t>(t.get_reg(2)), static_cast<int32_t*>(guest_to_host(t.get_reg(3)))) : 0);
}

void hle_eglGetCurrentContext(GuestThread& t) {
    using Fn = void* (*)();
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglGetCurrentContext"));
    t.ret_u32(fn ? intern_egl_ptr(fn()) : 0);
}

void hle_eglSwapInterval(GuestThread& t) {
    using Fn = uint32_t (*)(void*, int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglSwapInterval"));
    t.ret_u32(fn ? fn(lookup_egl_ptr(t.get_reg(0)), static_cast<int32_t>(t.get_reg(1))) : 0);
}

void hle_eglReleaseThread(GuestThread& t) {
    using Fn = uint32_t (*)();
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglReleaseThread"));
    t.ret_u32(fn ? fn() : 1);
}

void hle_eglWaitClient(GuestThread& t) {
    using Fn = uint32_t (*)();
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglWaitClient"));
    t.ret_u32(fn ? fn() : 1);
}

void hle_eglWaitGL(GuestThread& t) {
    using Fn = uint32_t (*)();
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglWaitGL"));
    t.ret_u32(fn ? fn() : 1);
}

void hle_eglWaitNative(GuestThread& t) {
    using Fn = uint32_t (*)(int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_egl("eglWaitNative"));
    t.ret_u32(fn ? fn(static_cast<int32_t>(t.get_reg(0))) : 1);
}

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

static inline uint32_t stack_arg_early(GuestThread& t, int idx) {
    return guest_read<uint32_t>(t.get_sp() + static_cast<uint32_t>(idx * 4));
}

static void* lookup_core_proc(const char* name) {
    if (!name) return nullptr;
    if (void* f = sym_gl3(name)) return f;
    if (void* f = sym_gl(name)) return f;
    using GetProc = void* (*)(const char*);
    static auto gp = reinterpret_cast<GetProc>(sym_egl("eglGetProcAddress"));
    return gp ? gp(name) : nullptr;
}

static void* lookup_ext_proc(const char* name) {
    if (!name) return nullptr;
    using GetProc = void* (*)(const char*);
    static auto gp = reinterpret_cast<GetProc>(sym_egl("eglGetProcAddress"));
    if (gp) {
        if (void* f = gp(name)) return f;
    }
    if (void* f = sym_gl(name)) return f;
    return sym_gl3(name);
}

struct GlProcCache {
    void* core_fn = nullptr;
    void* ext_fn = nullptr;
    bool core_checked = false;
    bool ext_checked = false;
};

static void* resolve_gl_proc(GlProcCache& cache, const char* core_name,
                             const char* ext_name, const char* ext_token,
                             bool prefer_core) {
    ContextCaps caps = get_current_context_caps();
    auto get_core = [&]() -> void* {
        if (!core_name || caps.major_version < 3) return nullptr;
        if (!cache.core_checked) {
            cache.core_fn = lookup_core_proc(core_name);
            cache.core_checked = true;
        }
        return cache.core_fn;
    };
    auto get_ext = [&]() -> void* {
        if (!ext_name) return nullptr;
        if (ext_token && !context_has_ext(caps, ext_token)) return nullptr;
        if (!cache.ext_checked) {
            cache.ext_fn = lookup_ext_proc(ext_name);
            cache.ext_checked = true;
        }
        return cache.ext_fn;
    };
    if (prefer_core) {
        if (void* f = get_core()) return f;
        if (void* f = get_ext()) return f;
    } else {
        if (void* f = get_ext()) return f;
        if (void* f = get_core()) return f;
    }
    return nullptr;
}

// Extension & GLES 3.0 functions
static void do_glDiscardFramebuffer(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, int32_t, const uint32_t*);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glInvalidateFramebuffer", "glDiscardFramebufferEXT", "GL_EXT_discard_framebuffer", prefer_core));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)),
               static_cast<const uint32_t*>(guest_to_host_const(t.get_reg(2))));
}
void hle_glInvalidateFramebuffer(GuestThread& t) { do_glDiscardFramebuffer(t, true); }
void hle_glDiscardFramebufferEXT(GuestThread& t) { do_glDiscardFramebuffer(t, false); }

static void do_glGenVertexArrays(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(int32_t, uint32_t*);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glGenVertexArrays", "glGenVertexArraysOES", "GL_OES_vertex_array_object", prefer_core));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<uint32_t*>(guest_to_host(t.get_reg(1))));
}
void hle_glGenVertexArrays(GuestThread& t) { do_glGenVertexArrays(t, true); }
void hle_glGenVertexArraysOES(GuestThread& t) { do_glGenVertexArrays(t, false); }

static void do_glBindVertexArray(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glBindVertexArray", "glBindVertexArrayOES", "GL_OES_vertex_array_object", prefer_core));
    if (fn) fn(t.get_reg(0));
}
void hle_glBindVertexArray(GuestThread& t) { do_glBindVertexArray(t, true); }
void hle_glBindVertexArrayOES(GuestThread& t) { do_glBindVertexArray(t, false); }

static void do_glDeleteVertexArrays(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(int32_t, const uint32_t*);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glDeleteVertexArrays", "glDeleteVertexArraysOES", "GL_OES_vertex_array_object", prefer_core));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<const uint32_t*>(guest_to_host_const(t.get_reg(1))));
}
void hle_glDeleteVertexArrays(GuestThread& t) { do_glDeleteVertexArrays(t, true); }
void hle_glDeleteVertexArraysOES(GuestThread& t) { do_glDeleteVertexArrays(t, false); }

static void do_glIsVertexArray(GuestThread& t, bool prefer_core) {
    using Fn = uint8_t (*)(uint32_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glIsVertexArray", "glIsVertexArrayOES", "GL_OES_vertex_array_object", prefer_core));
    t.ret_u32(fn ? fn(t.get_reg(0)) : 0);
}
void hle_glIsVertexArray(GuestThread& t) { do_glIsVertexArray(t, true); }
void hle_glIsVertexArrayOES(GuestThread& t) { do_glIsVertexArray(t, false); }

// Shadow-buffered map/unmap so guest ARM32 code can read/write mapped GPU buffers inside 32-bit guest RAM
struct MappedBuffer {
    void*    ctx = nullptr;
    uint32_t buf_id = 0;
    uint32_t guest_buf = 0;
    void*    host_ptr = nullptr;
    uint32_t length = 0;
    uint32_t access = 0;
};
std::mutex g_map_mutex;
std::unordered_map<uint64_t, MappedBuffer> g_mapped_buffers;

uint32_t get_bound_buffer_id(uint32_t target) {
    using GetInt = void (*)(uint32_t, int32_t*);
    static auto get_int = reinterpret_cast<GetInt>(sym_gl("glGetIntegerv"));
    uint32_t binding_enum = 0;
    switch (target) {
        case 0x8892u: binding_enum = 0x8894u; break; // GL_ARRAY_BUFFER -> GL_ARRAY_BUFFER_BINDING
        case 0x8893u: binding_enum = 0x8895u; break; // GL_ELEMENT_ARRAY_BUFFER -> GL_ELEMENT_ARRAY_BUFFER_BINDING
        case 0x88EBu: binding_enum = 0x88EDu; break; // GL_PIXEL_PACK_BUFFER -> GL_PIXEL_PACK_BUFFER_BINDING
        case 0x88ECu: binding_enum = 0x88EFu; break; // GL_PIXEL_UNPACK_BUFFER -> GL_PIXEL_UNPACK_BUFFER_BINDING
        case 0x8A11u: binding_enum = 0x8A28u; break; // GL_UNIFORM_BUFFER -> GL_UNIFORM_BUFFER_BINDING
        case 0x8C8Eu: binding_enum = 0x8C8Fu; break; // GL_TRANSFORM_FEEDBACK_BUFFER -> GL_TRANSFORM_FEEDBACK_BUFFER_BINDING
        case 0x8F36u: binding_enum = 0x8F36u; break; // GL_COPY_READ_BUFFER_BINDING
        case 0x8F37u: binding_enum = 0x8F37u; break; // GL_COPY_WRITE_BUFFER_BINDING
        default: break;
    }
    int32_t buf_id = 0;
    if (binding_enum && get_int) get_int(binding_enum, &buf_id);
    return static_cast<uint32_t>(buf_id);
}

uint64_t mapped_buffer_key(uint32_t target, void** out_ctx = nullptr, uint32_t* out_buf_id = nullptr) {
    void* ctx = current_egl_context();
    uint32_t buf_id = get_bound_buffer_id(target);
    if (out_ctx) *out_ctx = ctx;
    if (out_buf_id) *out_buf_id = buf_id;
    uint64_t ch = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ctx));
    return (ch * 11400714819323198485ull) ^ static_cast<uint64_t>(buf_id);
}

static void do_glTexStorage2D(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, int32_t, int32_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glTexStorage2D", "glTexStorage2DEXT", "GL_EXT_texture_storage", prefer_core));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)));
}
void hle_glTexStorage2D(GuestThread& t) { do_glTexStorage2D(t, true); }
void hle_glTexStorage2DEXT(GuestThread& t) { do_glTexStorage2D(t, false); }

static void do_glTexStorage3D(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, int32_t, int32_t, int32_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glTexStorage3D", "glTexStorage3DEXT", "GL_EXT_texture_storage", prefer_core));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)),
               static_cast<int32_t>(stack_arg_early(t, 1)));
}
void hle_glTexStorage3D(GuestThread& t) { do_glTexStorage3D(t, true); }
void hle_glTexStorage3DEXT(GuestThread& t) { do_glTexStorage3D(t, false); }

void hle_glMapBufferOES(GuestThread& t) {
    using Fn = void* (*)(uint32_t, uint32_t);
    using UnmapFn = uint8_t (*)(uint32_t);
    using GetBufParam = void (*)(uint32_t, uint32_t, int32_t*);
    using GetErrFn = uint32_t (*)();
    static GlProcCache map_cache;
    static GlProcCache unmap_cache;
    static auto get_param = reinterpret_cast<GetBufParam>(sym_gl("glGetBufferParameteriv"));
    static auto get_err = reinterpret_cast<GetErrFn>(sym_gl("glGetError"));
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        map_cache, nullptr, "glMapBufferOES", "GL_OES_mapbuffer", false));
    auto unmap_fn = reinterpret_cast<UnmapFn>(resolve_gl_proc(
        unmap_cache, "glUnmapBuffer", "glUnmapBufferOES", "GL_OES_mapbuffer", false));
    uint32_t target = t.get_reg(0);
    uint32_t access = t.get_reg(1);
    int32_t buf_size = 0;
    if (get_param) get_param(target, 0x8764 /* GL_BUFFER_SIZE */, &buf_size);
    void* hp = fn ? fn(target, access) : nullptr;
    if (!hp || buf_size <= 0) {
        static int s_err_count = 0;
        if (s_err_count < 16) {
            ++s_err_count;
            LOGE("glMapBufferOES(target=0x%x, access=0x%x, size=%d) returned NULL (fn=%p, err=0x%x)",
                 target, access, buf_size, reinterpret_cast<void*>(fn), get_err ? get_err() : 0u);
        }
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
    void* ctx = nullptr;
    uint32_t buf_id = 0;
    uint64_t key = mapped_buffer_key(target, &ctx, &buf_id);
    {
        std::lock_guard<std::mutex> lock(g_map_mutex);
        auto it = g_mapped_buffers.find(key);
        if (it != g_mapped_buffers.end() && it->second.guest_buf) {
            guest_free(it->second.guest_buf);
        }
        g_mapped_buffers[key] = {ctx, buf_id, gbuf, hp, static_cast<uint32_t>(buf_size), access_bits};
    }
    t.ret_u32(gbuf);
}

static void do_glMapBufferRange(GuestThread& t, bool prefer_core) {
    using Fn = void* (*)(uint32_t, intptr_t, intptr_t, uint32_t);
    using UnmapFn = uint8_t (*)(uint32_t);
    using GetErrFn = uint32_t (*)();
    static GlProcCache map_cache;
    static GlProcCache unmap_cache;
    static auto get_err = reinterpret_cast<GetErrFn>(sym_gl("glGetError"));
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        map_cache, "glMapBufferRange", "glMapBufferRangeEXT", "GL_EXT_map_buffer_range", prefer_core));
    auto unmap_fn = reinterpret_cast<UnmapFn>(resolve_gl_proc(
        unmap_cache, "glUnmapBuffer", "glUnmapBufferOES", "GL_OES_mapbuffer", prefer_core));
    uint32_t target = t.get_reg(0);
    int32_t offset = static_cast<int32_t>(t.get_reg(1));
    int32_t length = static_cast<int32_t>(t.get_reg(2));
    uint32_t access = t.get_reg(3);
    if (!fn) {
        static bool logged_missing = false;
        if (!logged_missing) {
            logged_missing = true;
            LOGE("glMapBufferRange unavailable for current context");
        }
        t.ret_u32(0);
        return;
    }
    void* hp = fn(target, offset, length, access);
    if (!hp || length <= 0) {
        static int s_err_count = 0;
        if (s_err_count < 16) {
            ++s_err_count;
            LOGE("glMapBufferRange(target=0x%x, off=%d, len=%d, access=0x%x) returned NULL (err=0x%x)",
                 target, offset, length, access, get_err ? get_err() : 0u);
        }
        if (hp && unmap_fn) unmap_fn(target);
        t.ret_u32(0);
        return;
    }
    uint32_t gbuf = guest_malloc(static_cast<uint32_t>(length));
    if (!gbuf) {
        if (unmap_fn) unmap_fn(target);
        t.ret_u32(0);
        return;
    }
    if (access & 0x0001u /* GL_MAP_READ_BIT */) {
        std::memcpy(guest_to_host(gbuf), hp, static_cast<size_t>(length));
    }
    void* ctx = nullptr;
    uint32_t buf_id = 0;
    uint64_t key = mapped_buffer_key(target, &ctx, &buf_id);
    {
        std::lock_guard<std::mutex> lock(g_map_mutex);
        auto it = g_mapped_buffers.find(key);
        if (it != g_mapped_buffers.end() && it->second.guest_buf) {
            guest_free(it->second.guest_buf);
        }
        g_mapped_buffers[key] = {ctx, buf_id, gbuf, hp, static_cast<uint32_t>(length), access};
    }
    t.ret_u32(gbuf);
}
void hle_glMapBufferRange(GuestThread& t) { do_glMapBufferRange(t, true); }
void hle_glMapBufferRangeEXT(GuestThread& t) { do_glMapBufferRange(t, false); }

static void do_glFlushMappedBufferRange(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, intptr_t, intptr_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glFlushMappedBufferRange", "glFlushMappedBufferRangeEXT", "GL_EXT_map_buffer_range", prefer_core));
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
void hle_glFlushMappedBufferRange(GuestThread& t) { do_glFlushMappedBufferRange(t, true); }
void hle_glFlushMappedBufferRangeEXT(GuestThread& t) { do_glFlushMappedBufferRange(t, false); }

static void do_glUnmapBuffer(GuestThread& t, bool prefer_core) {
    using Fn = uint8_t (*)(uint32_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glUnmapBuffer", "glUnmapBufferOES", "GL_OES_mapbuffer", prefer_core));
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
void hle_glUnmapBuffer(GuestThread& t) { do_glUnmapBuffer(t, true); }
void hle_glUnmapBufferOES(GuestThread& t) { do_glUnmapBuffer(t, false); }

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

static void do_glRenderbufferStorageMultisample(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, int32_t, int32_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glRenderbufferStorageMultisample", "glRenderbufferStorageMultisampleEXT",
        "GL_EXT_multisampled_render_to_texture", prefer_core));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)));
}
void hle_glRenderbufferStorageMultisample(GuestThread& t) { do_glRenderbufferStorageMultisample(t, true); }
void hle_glRenderbufferStorageMultisampleEXT(GuestThread& t) { do_glRenderbufferStorageMultisample(t, false); }

void hle_glFramebufferTexture2DMultisampleEXT(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, uint32_t, uint32_t, int32_t, int32_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, nullptr, "glFramebufferTexture2DMultisampleEXT",
        "GL_EXT_multisampled_render_to_texture", false));
    if (fn) fn(t.get_reg(0), t.get_reg(1), t.get_reg(2), t.get_reg(3),
               static_cast<int32_t>(stack_arg_early(t, 0)), static_cast<int32_t>(stack_arg_early(t, 1)));
}

static void do_glBlitFramebuffer(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, uint32_t);
    static GlProcCache nv_cache;
    static GlProcCache angle_cache;
    ContextCaps caps = get_current_context_caps();
    Fn fn = nullptr;
    if (!prefer_core && context_has_ext(caps, "GL_NV_framebuffer_blit")) {
        fn = reinterpret_cast<Fn>(resolve_gl_proc(
            nv_cache, "glBlitFramebuffer", "glBlitFramebufferNV", "GL_NV_framebuffer_blit", false));
    } else if (!prefer_core && context_has_ext(caps, "GL_ANGLE_framebuffer_blit")) {
        fn = reinterpret_cast<Fn>(resolve_gl_proc(
            angle_cache, "glBlitFramebuffer", "glBlitFramebufferANGLE", "GL_ANGLE_framebuffer_blit", false));
    } else {
        fn = reinterpret_cast<Fn>(resolve_gl_proc(
            nv_cache, "glBlitFramebuffer", "glBlitFramebufferNV", "GL_NV_framebuffer_blit", prefer_core));
    }
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<int32_t>(t.get_reg(1)),
               static_cast<int32_t>(t.get_reg(2)), static_cast<int32_t>(t.get_reg(3)),
               static_cast<int32_t>(stack_arg_early(t, 0)), static_cast<int32_t>(stack_arg_early(t, 1)),
               static_cast<int32_t>(stack_arg_early(t, 2)), static_cast<int32_t>(stack_arg_early(t, 3)),
               stack_arg_early(t, 4), stack_arg_early(t, 5));
}
void hle_glBlitFramebuffer(GuestThread& t) { do_glBlitFramebuffer(t, true); }
void hle_glBlitFramebufferEXT(GuestThread& t) { do_glBlitFramebuffer(t, false); }

static void do_glTexImage3D(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, uint32_t, const void*);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glTexImage3D", "glTexImage3DOES", "GL_OES_texture_3D", prefer_core));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)),
               static_cast<int32_t>(stack_arg_early(t, 1)), static_cast<int32_t>(stack_arg_early(t, 2)),
               stack_arg_early(t, 3), stack_arg_early(t, 4),
               resolve_pixel_ptr_const(stack_arg_early(t, 5), 0x88EFu));
}
void hle_glTexImage3D(GuestThread& t) { do_glTexImage3D(t, true); }
void hle_glTexImage3DOES(GuestThread& t) { do_glTexImage3D(t, false); }

static void do_glTexSubImage3D(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, uint32_t, const void*);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glTexSubImage3D", "glTexSubImage3DOES", "GL_OES_texture_3D", prefer_core));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), static_cast<int32_t>(t.get_reg(2)),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)),
               static_cast<int32_t>(stack_arg_early(t, 1)), static_cast<int32_t>(stack_arg_early(t, 2)),
               static_cast<int32_t>(stack_arg_early(t, 3)), stack_arg_early(t, 4),
               stack_arg_early(t, 5), resolve_pixel_ptr_const(stack_arg_early(t, 6), 0x88EFu));
}
void hle_glTexSubImage3D(GuestThread& t) { do_glTexSubImage3D(t, true); }
void hle_glTexSubImage3DOES(GuestThread& t) { do_glTexSubImage3D(t, false); }

static void do_glCompressedTexImage3D(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, const void*);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glCompressedTexImage3D", "glCompressedTexImage3DOES", "GL_OES_texture_3D", prefer_core));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)),
               static_cast<int32_t>(stack_arg_early(t, 1)), static_cast<int32_t>(stack_arg_early(t, 2)),
               static_cast<int32_t>(stack_arg_early(t, 3)),
               resolve_pixel_ptr_const(stack_arg_early(t, 4), 0x88EFu));
}
void hle_glCompressedTexImage3D(GuestThread& t) { do_glCompressedTexImage3D(t, true); }
void hle_glCompressedTexImage3DOES(GuestThread& t) { do_glCompressedTexImage3D(t, false); }

static void do_glCompressedTexSubImage3D(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, int32_t, const void*);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glCompressedTexSubImage3D", "glCompressedTexSubImage3DOES", "GL_OES_texture_3D", prefer_core));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), static_cast<int32_t>(t.get_reg(2)),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg_early(t, 0)),
               static_cast<int32_t>(stack_arg_early(t, 1)), static_cast<int32_t>(stack_arg_early(t, 2)),
               static_cast<int32_t>(stack_arg_early(t, 3)), stack_arg_early(t, 4),
               static_cast<int32_t>(stack_arg_early(t, 5)),
               resolve_pixel_ptr_const(stack_arg_early(t, 6), 0x88EFu));
}
void hle_glCompressedTexSubImage3D(GuestThread& t) { do_glCompressedTexSubImage3D(t, true); }
void hle_glCompressedTexSubImage3DOES(GuestThread& t) { do_glCompressedTexSubImage3D(t, false); }

static void do_glDrawBuffers(GuestThread& t, bool prefer_core, bool prefer_nv) {
    using Fn = void (*)(int32_t, const uint32_t*);
    static GlProcCache ext_cache;
    static GlProcCache nv_cache;
    ContextCaps caps = get_current_context_caps();
    Fn fn = nullptr;
    if (prefer_core && caps.major_version >= 3) {
        fn = reinterpret_cast<Fn>(resolve_gl_proc(
            ext_cache, "glDrawBuffers", "glDrawBuffersEXT", "GL_EXT_draw_buffers", true));
    } else if (prefer_nv && context_has_ext(caps, "GL_NV_draw_buffers")) {
        fn = reinterpret_cast<Fn>(resolve_gl_proc(
            nv_cache, "glDrawBuffers", "glDrawBuffersNV", "GL_NV_draw_buffers", false));
    } else if (context_has_ext(caps, "GL_EXT_draw_buffers")) {
        fn = reinterpret_cast<Fn>(resolve_gl_proc(
            ext_cache, "glDrawBuffers", "glDrawBuffersEXT", "GL_EXT_draw_buffers", false));
    } else if (context_has_ext(caps, "GL_NV_draw_buffers")) {
        fn = reinterpret_cast<Fn>(resolve_gl_proc(
            nv_cache, "glDrawBuffers", "glDrawBuffersNV", "GL_NV_draw_buffers", false));
    } else if (caps.major_version >= 3) {
        fn = reinterpret_cast<Fn>(resolve_gl_proc(
            ext_cache, "glDrawBuffers", nullptr, nullptr, true));
    }
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)),
               static_cast<const uint32_t*>(guest_to_host_const(t.get_reg(1))));
}
void hle_glDrawBuffers(GuestThread& t) { do_glDrawBuffers(t, true, false); }
void hle_glDrawBuffersEXT(GuestThread& t) { do_glDrawBuffers(t, false, false); }
void hle_glDrawBuffersNV(GuestThread& t) { do_glDrawBuffers(t, false, true); }

static void do_glReadBuffer(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glReadBuffer", "glReadBufferNV", "GL_NV_read_buffer", prefer_core));
    if (fn) fn(t.get_reg(0));
}
void hle_glReadBuffer(GuestThread& t) { do_glReadBuffer(t, true); }
void hle_glReadBufferNV(GuestThread& t) { do_glReadBuffer(t, false); }

static void do_glGenQueries(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(int32_t, uint32_t*);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glGenQueries", "glGenQueriesEXT", "GL_EXT_occlusion_query_boolean", prefer_core));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<uint32_t*>(guest_to_host(t.get_reg(1))));
}
void hle_glGenQueries(GuestThread& t) { do_glGenQueries(t, true); }
void hle_glGenQueriesEXT(GuestThread& t) { do_glGenQueries(t, false); }

static void do_glDeleteQueries(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(int32_t, const uint32_t*);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glDeleteQueries", "glDeleteQueriesEXT", "GL_EXT_occlusion_query_boolean", prefer_core));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<const uint32_t*>(guest_to_host_const(t.get_reg(1))));
}
void hle_glDeleteQueries(GuestThread& t) { do_glDeleteQueries(t, true); }
void hle_glDeleteQueriesEXT(GuestThread& t) { do_glDeleteQueries(t, false); }

static void do_glBeginQuery(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, uint32_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glBeginQuery", "glBeginQueryEXT", "GL_EXT_occlusion_query_boolean", prefer_core));
    if (fn) fn(t.get_reg(0), t.get_reg(1));
}
void hle_glBeginQuery(GuestThread& t) { do_glBeginQuery(t, true); }
void hle_glBeginQueryEXT(GuestThread& t) { do_glBeginQuery(t, false); }

static void do_glEndQuery(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glEndQuery", "glEndQueryEXT", "GL_EXT_occlusion_query_boolean", prefer_core));
    if (fn) fn(t.get_reg(0));
}
void hle_glEndQuery(GuestThread& t) { do_glEndQuery(t, true); }
void hle_glEndQueryEXT(GuestThread& t) { do_glEndQuery(t, false); }

static void do_glGetQueryObjectuiv(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, uint32_t, uint32_t*);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glGetQueryObjectuiv", "glGetQueryObjectuivEXT", "GL_EXT_occlusion_query_boolean", prefer_core));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<uint32_t*>(guest_to_host(t.get_reg(2))));
}
void hle_glGetQueryObjectuiv(GuestThread& t) { do_glGetQueryObjectuiv(t, true); }
void hle_glGetQueryObjectuivEXT(GuestThread& t) { do_glGetQueryObjectuiv(t, false); }

static void do_glGetQueryiv(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, uint32_t, int32_t*);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glGetQueryiv", "glGetQueryivEXT", "GL_EXT_occlusion_query_boolean", prefer_core));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<int32_t*>(guest_to_host(t.get_reg(2))));
}
void hle_glGetQueryiv(GuestThread& t) { do_glGetQueryiv(t, true); }
void hle_glGetQueryivEXT(GuestThread& t) { do_glGetQueryiv(t, false); }

static void do_glIsQuery(GuestThread& t, bool prefer_core) {
    using Fn = uint8_t (*)(uint32_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glIsQuery", "glIsQueryEXT", "GL_EXT_occlusion_query_boolean", prefer_core));
    t.ret_u32(fn ? fn(t.get_reg(0)) : 0);
}
void hle_glIsQuery(GuestThread& t) { do_glIsQuery(t, true); }
void hle_glIsQueryEXT(GuestThread& t) { do_glIsQuery(t, false); }

void hle_glGetStringi(GuestThread& t) {
    using Fn = const char* (*)(uint32_t, uint32_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(cache, "glGetStringi", nullptr, nullptr, true));
    const char* s = fn ? fn(t.get_reg(0), t.get_reg(1)) : nullptr;
    t.ret_u32(guest_intern_string(s));
}

void hle_eglCreateSyncKHR(GuestThread& t) {
    using Fn = void* (*)(void*, uint32_t, const int32_t*);
    static auto fn = reinterpret_cast<Fn>(lookup_ext_proc("eglCreateSyncKHR"));
    void* s = fn ? fn(lookup_egl_ptr(t.get_reg(0)), t.get_reg(1),
                      static_cast<const int32_t*>(guest_to_host_const(t.get_reg(2)))) : nullptr;
    t.ret_u32(intern_egl_ptr(s));
}
void hle_eglDestroySyncKHR(GuestThread& t) {
    using Fn = uint32_t (*)(void*, void*);
    static auto fn = reinterpret_cast<Fn>(lookup_ext_proc("eglDestroySyncKHR"));
    t.ret_u32(fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1))) : 0);
}
void hle_eglClientWaitSyncKHR(GuestThread& t) {
    using Fn = int32_t (*)(void*, void*, int32_t, uint64_t);
    static auto fn = reinterpret_cast<Fn>(lookup_ext_proc("eglClientWaitSyncKHR"));
    uint64_t timeout = guest_read<uint64_t>(t.get_sp());
    t.ret_s32(fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1)),
                      static_cast<int32_t>(t.get_reg(2)), timeout) : 0);
}
void hle_eglGetSyncAttribKHR(GuestThread& t) {
    using Fn = uint32_t (*)(void*, void*, int32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(lookup_ext_proc("eglGetSyncAttribKHR"));
    t.ret_u32(fn ? fn(lookup_egl_ptr(t.get_reg(0)), lookup_egl_ptr(t.get_reg(1)),
                      static_cast<int32_t>(t.get_reg(2)), static_cast<int32_t*>(guest_to_host(t.get_reg(3)))) : 0);
}

static void do_glGetProgramBinary(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, int32_t, int32_t*, uint32_t*, void*);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glGetProgramBinary", "glGetProgramBinaryOES", "GL_OES_get_program_binary", prefer_core));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)),
               static_cast<int32_t*>(guest_to_host(t.get_reg(2))),
               static_cast<uint32_t*>(guest_to_host(t.get_reg(3))),
               guest_to_host(stack_arg_early(t, 0)));
}
void hle_glGetProgramBinary(GuestThread& t) { do_glGetProgramBinary(t, true); }
void hle_glGetProgramBinaryOES(GuestThread& t) { do_glGetProgramBinary(t, false); }

static void do_glProgramBinary(GuestThread& t, bool prefer_core) {
    using Fn = void (*)(uint32_t, uint32_t, const void*, int32_t);
    static GlProcCache cache;
    auto fn = reinterpret_cast<Fn>(resolve_gl_proc(
        cache, "glProgramBinary", "glProgramBinaryOES", "GL_OES_get_program_binary", prefer_core));
    if (fn) fn(t.get_reg(0), t.get_reg(1),
               guest_to_host_const(t.get_reg(2)), static_cast<int32_t>(t.get_reg(3)));
}
void hle_glProgramBinary(GuestThread& t) { do_glProgramBinary(t, true); }
void hle_glProgramBinaryOES(GuestThread& t) { do_glProgramBinary(t, false); }

void hle_eglGetProcAddress(GuestThread& t) {
    const char* name = guest_str(t.get_reg(0));
    if (!name) { t.ret_u32(0); return; }
    uint32_t thunk = find_hle_thunk(name);
    if (thunk) { t.ret_u32(thunk); return; }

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
GL_VOID2(glBlendEquationSeparate, uint32_t, uint32_t)
GL_VOID4(glBlendFuncSeparate, uint32_t, uint32_t, uint32_t, uint32_t)
GL_VOID1(glClear, uint32_t)
GL_VOID1(glClearStencil, int32_t)
GL_VOID4(glColorMask, uint8_t, uint8_t, uint8_t, uint8_t)
static void hle_glCompileShader(GuestThread& t) {
    using Fn = void (*)(uint32_t);
    using GetShaderIv = void (*)(uint32_t, uint32_t, int32_t*);
    using GetLog = void (*)(uint32_t, int32_t, int32_t*, char*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glCompileShader"));
    static auto get_iv = reinterpret_cast<GetShaderIv>(sym_gl("glGetShaderiv"));
    static auto get_log = reinterpret_cast<GetLog>(sym_gl("glGetShaderInfoLog"));
    uint32_t shader = t.get_reg(0);
    if (!fn) return;
    fn(shader);
    if (get_iv) {
        int32_t ok = 1;
        get_iv(shader, 0x8B81u /* GL_COMPILE_STATUS */, &ok);
        if (!ok) {
            char log_buf[512]{};
            int32_t len = 0;
            if (get_log) get_log(shader, sizeof(log_buf) - 1, &len, log_buf);
            LOGE("glCompileShader(%u) FAILED: %s", shader, log_buf);
        }
    }
}
GL_VOID1(glCullFace, uint32_t)
GL_VOID2(glDetachShader, uint32_t, uint32_t)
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
GL_VOID2(glHint, uint32_t, uint32_t)
static void hle_glLinkProgram(GuestThread& t) {
    using Fn = void (*)(uint32_t);
    using GetProgIv = void (*)(uint32_t, uint32_t, int32_t*);
    using GetLog = void (*)(uint32_t, int32_t, int32_t*, char*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glLinkProgram"));
    static auto get_iv = reinterpret_cast<GetProgIv>(sym_gl("glGetProgramiv"));
    static auto get_log = reinterpret_cast<GetLog>(sym_gl("glGetProgramInfoLog"));
    uint32_t prog = t.get_reg(0);
    if (!fn) return;
    fn(prog);
    if (get_iv) {
        int32_t ok = 1;
        get_iv(prog, 0x8B82u /* GL_LINK_STATUS */, &ok);
        if (!ok) {
            char log_buf[512]{};
            int32_t len = 0;
            if (get_log) get_log(prog, sizeof(log_buf) - 1, &len, log_buf);
            LOGE("glLinkProgram(%u) FAILED: %s", prog, log_buf);
        }
    }
}
GL_VOID2(glPixelStorei, uint32_t, int32_t)
GL_VOID0(glReleaseShaderCompiler)
GL_VOID4(glRenderbufferStorage, uint32_t, uint32_t, int32_t, int32_t)
GL_VOID4(glScissor, int32_t, int32_t, int32_t, int32_t)
GL_VOID3(glStencilFunc, uint32_t, int32_t, uint32_t)
GL_VOID4(glStencilFuncSeparate, uint32_t, uint32_t, int32_t, uint32_t)
GL_VOID1(glStencilMask, uint32_t)
GL_VOID2(glStencilMaskSeparate, uint32_t, uint32_t)
GL_VOID3(glStencilOp, uint32_t, uint32_t, uint32_t)
GL_VOID4(glStencilOpSeparate, uint32_t, uint32_t, uint32_t, uint32_t)
GL_VOID3(glTexParameteri, uint32_t, uint32_t, int32_t)
GL_VOID2(glUniform1i, int32_t, int32_t)
GL_VOID3(glUniform2i, int32_t, int32_t, int32_t)
GL_VOID4(glUniform3i, int32_t, int32_t, int32_t, int32_t)
GL_VOID1(glUseProgram, uint32_t)
GL_VOID1(glValidateProgram, uint32_t)
GL_VOID4(glViewport, int32_t, int32_t, int32_t, int32_t)

#define GL_IS_FN(name) \
    static void hle_##name(GuestThread& t) { \
        using Fn = uint8_t (*)(uint32_t); \
        static auto fn = reinterpret_cast<Fn>(sym_gl(#name)); \
        t.ret_u32(fn ? fn(t.get_reg(0)) : 0); \
    }

GL_IS_FN(glIsBuffer)
GL_IS_FN(glIsEnabled)
GL_IS_FN(glIsFramebuffer)
GL_IS_FN(glIsProgram)
GL_IS_FN(glIsRenderbuffer)
GL_IS_FN(glIsShader)
GL_IS_FN(glIsTexture)

static void hle_glBindAttribLocation(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, const char*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glBindAttribLocation"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), guest_str(t.get_reg(2)));
}
static void hle_glCopyTexImage2D(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glCopyTexImage2D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg(t, 0)),
               static_cast<int32_t>(stack_arg(t, 1)), static_cast<int32_t>(stack_arg(t, 2)),
               static_cast<int32_t>(stack_arg(t, 3)));
}
static void hle_glGetAttachedShaders(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, int32_t*, uint32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetAttachedShaders"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)),
               static_cast<int32_t*>(guest_to_host(t.get_reg(2))),
               static_cast<uint32_t*>(guest_to_host(t.get_reg(3))));
}
static void hle_glGetBooleanv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint8_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetBooleanv"));
    if (fn) fn(t.get_reg(0), static_cast<uint8_t*>(guest_to_host(t.get_reg(1))));
}
static void hle_glGetBufferParameteriv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetBufferParameteriv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<int32_t*>(guest_to_host(t.get_reg(2))));
}
static void hle_glGetFramebufferAttachmentParameteriv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, uint32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetFramebufferAttachmentParameteriv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), t.get_reg(2), static_cast<int32_t*>(guest_to_host(t.get_reg(3))));
}
static void hle_glGetRenderbufferParameteriv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetRenderbufferParameteriv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<int32_t*>(guest_to_host(t.get_reg(2))));
}
static void hle_glGetShaderPrecisionFormat(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, int32_t*, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetShaderPrecisionFormat"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<int32_t*>(guest_to_host(t.get_reg(2))),
               static_cast<int32_t*>(guest_to_host(t.get_reg(3))));
}
static void hle_glGetTexParameterfv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetTexParameterfv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<float*>(guest_to_host(t.get_reg(2))));
}
static void hle_glGetTexParameteriv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetTexParameteriv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<int32_t*>(guest_to_host(t.get_reg(2))));
}
static void hle_glGetUniformfv(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetUniformfv"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), static_cast<float*>(guest_to_host(t.get_reg(2))));
}
static void hle_glGetUniformiv(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetUniformiv"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), static_cast<int32_t*>(guest_to_host(t.get_reg(2))));
}
static void hle_glGetVertexAttribfv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetVertexAttribfv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<float*>(guest_to_host(t.get_reg(2))));
}
static void hle_glGetVertexAttribiv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetVertexAttribiv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<int32_t*>(guest_to_host(t.get_reg(2))));
}
static void hle_glGetVertexAttribPointerv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, void**);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glGetVertexAttribPointerv"));
    if (!fn) return;
    void* ptr = nullptr;
    fn(t.get_reg(0), t.get_reg(1), &ptr);
    if (t.get_reg(2)) {
        uint32_t gva = host_to_guest(ptr);
        if (!gva && ptr) gva = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(ptr));
        guest_write<uint32_t>(t.get_reg(2), gva);
    }
}
static void hle_glShaderBinary(GuestThread& t) {
    using Fn = void (*)(int32_t, const uint32_t*, uint32_t, const void*, int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glShaderBinary"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<const uint32_t*>(guest_to_host_const(t.get_reg(1))),
               t.get_reg(2), guest_to_host_const(t.get_reg(3)), static_cast<int32_t>(stack_arg(t, 0)));
}
static void hle_glTexParameterfv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, const float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glTexParameterfv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<const float*>(guest_to_host_const(t.get_reg(2))));
}
static void hle_glTexParameteriv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, const int32_t*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glTexParameteriv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<const int32_t*>(guest_to_host_const(t.get_reg(2))));
}
static void hle_glUniform2f(GuestThread& t) {
    using Fn = void (*)(int32_t, float, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glUniform2f"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), u32_to_f32(t.get_reg(1)), u32_to_f32(t.get_reg(2)));
}
static void hle_glUniform3f(GuestThread& t) {
    using Fn = void (*)(int32_t, float, float, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glUniform3f"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), u32_to_f32(t.get_reg(1)), u32_to_f32(t.get_reg(2)), u32_to_f32(t.get_reg(3)));
}
static void hle_glUniform4f(GuestThread& t) {
    using Fn = void (*)(int32_t, float, float, float, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glUniform4f"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), u32_to_f32(t.get_reg(1)), u32_to_f32(t.get_reg(2)),
               u32_to_f32(t.get_reg(3)), u32_to_f32(stack_arg(t, 0)));
}
static void hle_glUniform4i(GuestThread& t) {
    using Fn = void (*)(int32_t, int32_t, int32_t, int32_t, int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glUniform4i"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), static_cast<int32_t>(t.get_reg(1)), static_cast<int32_t>(t.get_reg(2)),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg(t, 0)));
}
static void hle_glVertexAttrib1f(GuestThread& t) {
    using Fn = void (*)(uint32_t, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glVertexAttrib1f"));
    if (fn) fn(t.get_reg(0), u32_to_f32(t.get_reg(1)));
}
static void hle_glVertexAttrib2f(GuestThread& t) {
    using Fn = void (*)(uint32_t, float, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glVertexAttrib2f"));
    if (fn) fn(t.get_reg(0), u32_to_f32(t.get_reg(1)), u32_to_f32(t.get_reg(2)));
}
static void hle_glVertexAttrib3f(GuestThread& t) {
    using Fn = void (*)(uint32_t, float, float, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glVertexAttrib3f"));
    if (fn) fn(t.get_reg(0), u32_to_f32(t.get_reg(1)), u32_to_f32(t.get_reg(2)), u32_to_f32(t.get_reg(3)));
}
static void hle_glVertexAttrib1fv(GuestThread& t) {
    using Fn = void (*)(uint32_t, const float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glVertexAttrib1fv"));
    if (fn) fn(t.get_reg(0), static_cast<const float*>(guest_to_host_const(t.get_reg(1))));
}
static void hle_glVertexAttrib2fv(GuestThread& t) {
    using Fn = void (*)(uint32_t, const float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glVertexAttrib2fv"));
    if (fn) fn(t.get_reg(0), static_cast<const float*>(guest_to_host_const(t.get_reg(1))));
}
static void hle_glVertexAttrib3fv(GuestThread& t) {
    using Fn = void (*)(uint32_t, const float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glVertexAttrib3fv"));
    if (fn) fn(t.get_reg(0), static_cast<const float*>(guest_to_host_const(t.get_reg(1))));
}
static void hle_glVertexAttrib4fv(GuestThread& t) {
    using Fn = void (*)(uint32_t, const float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glVertexAttrib4fv"));
    if (fn) fn(t.get_reg(0), static_cast<const float*>(guest_to_host_const(t.get_reg(1))));
}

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
    void* ctx = current_egl_context();
    if (n > 0 && ids) {
        std::lock_guard<std::mutex> lock(g_map_mutex);
        for (int32_t i = 0; i < n; ++i) {
            uint32_t bid = ids[i];
            if (!bid) continue;
            for (auto it = g_mapped_buffers.begin(); it != g_mapped_buffers.end(); ) {
                if (it->second.ctx == ctx && it->second.buf_id == bid) {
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
    void* ctx = current_egl_context();
    if (ctx) {
        std::lock_guard<std::mutex> lock(g_ctx_caps_mutex);
        auto it = g_ctx_caps.find(ctx);
        if (it != g_ctx_caps.end()) {
            auto sit = it->second.interned_strings.find(name);
            if (sit != it->second.interned_strings.end()) {
                t.ret_u32(sit->second);
                return;
            }
        }
    }
    const char* s = fn ? fn(name) : nullptr;
    uint32_t gs = guest_intern_string(s);
    if (gs && ctx) {
        std::lock_guard<std::mutex> lock(g_ctx_caps_mutex);
        g_ctx_caps[ctx].interned_strings[name] = gs;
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
               resolve_pixel_ptr_const(stack_arg(t, 4), 0x88EFu));
}

static void hle_glTexSubImage2D(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, uint32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glTexSubImage2D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), static_cast<int32_t>(t.get_reg(2)),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg(t, 0)),
               static_cast<int32_t>(stack_arg(t, 1)), stack_arg(t, 2), stack_arg(t, 3),
               resolve_pixel_ptr_const(stack_arg(t, 4), 0x88EFu));
}

static void hle_glCompressedTexImage2D(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, uint32_t, int32_t, int32_t, int32_t, int32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glCompressedTexImage2D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), t.get_reg(2),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg(t, 0)),
               static_cast<int32_t>(stack_arg(t, 1)), static_cast<int32_t>(stack_arg(t, 2)),
               resolve_pixel_ptr_const(stack_arg(t, 3), 0x88EFu));
}

static void hle_glCompressedTexSubImage2D(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, int32_t, int32_t, int32_t, int32_t, uint32_t, int32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(sym_gl("glCompressedTexSubImage2D"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), static_cast<int32_t>(t.get_reg(2)),
               static_cast<int32_t>(t.get_reg(3)), static_cast<int32_t>(stack_arg(t, 0)),
               static_cast<int32_t>(stack_arg(t, 1)), stack_arg(t, 2),
               static_cast<int32_t>(stack_arg(t, 3)), resolve_pixel_ptr_const(stack_arg(t, 4), 0x88EFu));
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
               stack_arg(t, 0), stack_arg(t, 1), resolve_pixel_ptr_mut(stack_arg(t, 2), 0x88EDu));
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

// ---------- GLES 1.1 Fixed-Function Pass-Through ----------
static const void* resolve_gles1_array_ptr(uint32_t ptr32) {
    using GetInt = void (*)(uint32_t, int32_t*);
    static auto get_int = reinterpret_cast<GetInt>(sym_gl("glGetIntegerv"));
    int32_t vbo = 0;
    if (get_int) get_int(0x8894 /* GL_ARRAY_BUFFER_BINDING */, &vbo);
    return (vbo != 0) ? reinterpret_cast<const void*>(static_cast<uintptr_t>(ptr32))
                      : guest_to_host_const(ptr32);
}

void hle_glAlphaFunc(GuestThread& t) {
    using Fn = void (*)(uint32_t, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glAlphaFunc"));
    if (fn) fn(t.get_reg(0), u32_to_f32(t.get_reg(1)));
}
void hle_glClientActiveTexture(GuestThread& t) {
    using Fn = void (*)(uint32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glClientActiveTexture"));
    if (fn) fn(t.get_reg(0));
}
void hle_glColor4f(GuestThread& t) {
    using Fn = void (*)(float, float, float, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glColor4f"));
    if (fn) fn(u32_to_f32(t.get_reg(0)), u32_to_f32(t.get_reg(1)), u32_to_f32(t.get_reg(2)), u32_to_f32(t.get_reg(3)));
}
void hle_glColorPointer(GuestThread& t) {
    using Fn = void (*)(int32_t, uint32_t, int32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glColorPointer"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), t.get_reg(1), static_cast<int32_t>(t.get_reg(2)), resolve_gles1_array_ptr(t.get_reg(3)));
}
void hle_glDisableClientState(GuestThread& t) {
    using Fn = void (*)(uint32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glDisableClientState"));
    if (fn) fn(t.get_reg(0));
}
void hle_glEnableClientState(GuestThread& t) {
    using Fn = void (*)(uint32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glEnableClientState"));
    if (fn) fn(t.get_reg(0));
}
void hle_glFogf(GuestThread& t) {
    using Fn = void (*)(uint32_t, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glFogf"));
    if (fn) fn(t.get_reg(0), u32_to_f32(t.get_reg(1)));
}
void hle_glFogfv(GuestThread& t) {
    using Fn = void (*)(uint32_t, const float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glFogfv"));
    if (fn) fn(t.get_reg(0), static_cast<const float*>(guest_to_host_const(t.get_reg(1))));
}
void hle_glFogx(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glFogx"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)));
}
void hle_glLightModelf(GuestThread& t) {
    using Fn = void (*)(uint32_t, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glLightModelf"));
    if (fn) fn(t.get_reg(0), u32_to_f32(t.get_reg(1)));
}
void hle_glLightModelfv(GuestThread& t) {
    using Fn = void (*)(uint32_t, const float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glLightModelfv"));
    if (fn) fn(t.get_reg(0), static_cast<const float*>(guest_to_host_const(t.get_reg(1))));
}
void hle_glLightf(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glLightf"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), u32_to_f32(t.get_reg(2)));
}
void hle_glLightfv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, const float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glLightfv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<const float*>(guest_to_host_const(t.get_reg(2))));
}
void hle_glLoadIdentity(GuestThread&) {
    using Fn = void (*)();
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glLoadIdentity"));
    if (fn) fn();
}
void hle_glLoadMatrixf(GuestThread& t) {
    using Fn = void (*)(const float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glLoadMatrixf"));
    if (fn) fn(static_cast<const float*>(guest_to_host_const(t.get_reg(0))));
}
void hle_glMaterialf(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glMaterialf"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), u32_to_f32(t.get_reg(2)));
}
void hle_glMaterialfv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, const float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glMaterialfv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<const float*>(guest_to_host_const(t.get_reg(2))));
}
void hle_glMatrixMode(GuestThread& t) {
    using Fn = void (*)(uint32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glMatrixMode"));
    if (fn) fn(t.get_reg(0));
}
void hle_glNormalPointer(GuestThread& t) {
    using Fn = void (*)(uint32_t, int32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glNormalPointer"));
    if (fn) fn(t.get_reg(0), static_cast<int32_t>(t.get_reg(1)), resolve_gles1_array_ptr(t.get_reg(2)));
}
void hle_glShadeModel(GuestThread& t) {
    using Fn = void (*)(uint32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glShadeModel"));
    if (fn) fn(t.get_reg(0));
}
void hle_glTexCoordPointer(GuestThread& t) {
    using Fn = void (*)(int32_t, uint32_t, int32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glTexCoordPointer"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), t.get_reg(1), static_cast<int32_t>(t.get_reg(2)), resolve_gles1_array_ptr(t.get_reg(3)));
}
void hle_glTexEnvf(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, float);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glTexEnvf"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), u32_to_f32(t.get_reg(2)));
}
void hle_glTexEnvfv(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, const float*);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glTexEnvfv"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<const float*>(guest_to_host_const(t.get_reg(2))));
}
void hle_glTexEnvi(GuestThread& t) {
    using Fn = void (*)(uint32_t, uint32_t, int32_t);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glTexEnvi"));
    if (fn) fn(t.get_reg(0), t.get_reg(1), static_cast<int32_t>(t.get_reg(2)));
}
void hle_glVertexPointer(GuestThread& t) {
    using Fn = void (*)(int32_t, uint32_t, int32_t, const void*);
    static auto fn = reinterpret_cast<Fn>(sym_gl1("glVertexPointer"));
    if (fn) fn(static_cast<int32_t>(t.get_reg(0)), t.get_reg(1), static_cast<int32_t>(t.get_reg(2)), resolve_gles1_array_ptr(t.get_reg(3)));
}

} // namespace

void register_hle_gles() {
#define REG(fn) register_hle_function(#fn, hle_##fn)
    REG(eglBindAPI);
    REG(eglChooseConfig);
    REG(eglClientWaitSyncKHR);
    REG(eglCreateContext);
    REG(eglCreatePbufferSurface);
    REG(eglCreateSyncKHR);
    REG(eglCreateWindowSurface);
    REG(eglDestroyContext);
    REG(eglDestroySurface);
    REG(eglDestroySyncKHR);
    REG(eglGetConfigAttrib);
    REG(eglGetConfigs);
    REG(eglGetCurrentContext);
    REG(eglGetCurrentDisplay);
    REG(eglGetCurrentSurface);
    REG(eglGetDisplay);
    REG(eglGetError);
    REG(eglGetProcAddress);
    REG(eglGetSyncAttribKHR);
    REG(eglInitialize);
    REG(eglMakeCurrent);
    REG(eglQueryAPI);
    REG(eglQueryContext);
    REG(eglQueryString);
    REG(eglQuerySurface);
    REG(eglReleaseThread);
    REG(eglSwapBuffers);
    REG(eglSwapInterval);
    REG(eglTerminate);
    REG(eglWaitClient);
    REG(eglWaitGL);
    REG(eglWaitNative);

    REG(glActiveTexture);
    REG(glAttachShader);
    REG(glBindAttribLocation);
    REG(glBindBuffer);
    REG(glBindFramebuffer);
    REG(glBindRenderbuffer);
    REG(glBindTexture);
    REG(glBindVertexArrayOES);
    REG(glBlendColor);
    REG(glBlendEquation);
    REG(glBlendEquationSeparate);
    REG(glBlendFunc);
    REG(glBlendFuncSeparate);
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
    REG(glCopyTexImage2D);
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
    REG(glDeleteVertexArraysOES);
    REG(glDepthFunc);
    REG(glDepthMask);
    REG(glDepthRangef);
    REG(glDetachShader);
    REG(glDisable);
    REG(glDisableVertexAttribArray);
    REG(glDiscardFramebufferEXT);
    REG(glDrawArrays);
    REG(glDrawElements);
    REG(glEnable);
    REG(glEnableVertexAttribArray);
    REG(glFinish);
    REG(glFlush);
    REG(glFlushMappedBufferRangeEXT);
    REG(glFramebufferRenderbuffer);
    REG(glFramebufferTexture2D);
    REG(glFrontFace);
    REG(glGenBuffers);
    REG(glGenFramebuffers);
    REG(glGenRenderbuffers);
    REG(glGenTextures);
    REG(glGenVertexArraysOES);
    REG(glGenerateMipmap);
    REG(glGetActiveAttrib);
    REG(glGetActiveUniform);
    REG(glGetAttachedShaders);
    REG(glGetAttribLocation);
    REG(glGetBooleanv);
    REG(glGetBufferParameteriv);
    REG(glGetBufferPointervOES);
    REG(glGetError);
    REG(glGetFloatv);
    REG(glGetFramebufferAttachmentParameteriv);
    REG(glGetIntegerv);
    REG(glGetProgramBinaryOES);
    REG(glGetProgramInfoLog);
    REG(glGetProgramiv);
    REG(glGetRenderbufferParameteriv);
    REG(glGetShaderInfoLog);
    REG(glGetShaderPrecisionFormat);
    REG(glGetShaderSource);
    REG(glGetShaderiv);
    REG(glGetString);
    REG(glGetTexParameterfv);
    REG(glGetTexParameteriv);
    REG(glGetUniformLocation);
    REG(glGetUniformfv);
    REG(glGetUniformiv);
    REG(glGetVertexAttribPointerv);
    REG(glGetVertexAttribfv);
    REG(glGetVertexAttribiv);
    REG(glHint);
    REG(glIsBuffer);
    REG(glIsEnabled);
    REG(glIsFramebuffer);
    REG(glIsProgram);
    REG(glIsRenderbuffer);
    REG(glIsShader);
    REG(glIsTexture);
    REG(glLineWidth);
    REG(glLinkProgram);
    REG(glMapBufferOES);
    REG(glMapBufferRangeEXT);
    REG(glPixelStorei);
    REG(glPolygonOffset);
    REG(glProgramBinaryOES);
    REG(glReadPixels);
    REG(glReleaseShaderCompiler);
    REG(glRenderbufferStorage);
    REG(glSampleCoverage);
    REG(glScissor);
    REG(glShaderBinary);
    REG(glShaderSource);
    REG(glStencilFunc);
    REG(glStencilFuncSeparate);
    REG(glStencilMask);
    REG(glStencilMaskSeparate);
    REG(glStencilOp);
    REG(glStencilOpSeparate);
    REG(glTexImage2D);
    REG(glTexParameterf);
    REG(glTexParameterfv);
    REG(glTexParameteri);
    REG(glTexParameteriv);
    REG(glTexSubImage2D);
    REG(glUniform1f);
    REG(glUniform1fv);
    REG(glUniform1i);
    REG(glUniform1iv);
    REG(glUniform2f);
    REG(glUniform2fv);
    REG(glUniform2i);
    REG(glUniform2iv);
    REG(glUniform3f);
    REG(glUniform3fv);
    REG(glUniform3i);
    REG(glUniform3iv);
    REG(glUniform4f);
    REG(glUniform4fv);
    REG(glUniform4i);
    REG(glUniform4iv);
    REG(glUniformMatrix2fv);
    REG(glUniformMatrix3fv);
    REG(glUniformMatrix4fv);
    REG(glUnmapBufferOES);
    REG(glUseProgram);
    REG(glValidateProgram);
    REG(glVertexAttrib1f);
    REG(glVertexAttrib1fv);
    REG(glVertexAttrib2f);
    REG(glVertexAttrib2fv);
    REG(glVertexAttrib3f);
    REG(glVertexAttrib3fv);
    REG(glVertexAttrib4f);
    REG(glVertexAttrib4fv);
    REG(glVertexAttribPointer);
    REG(glViewport);

    // Core GLES 3.0 & EXT/OES aliases (context-aware resolution)
    REG(glMapBufferRange);
    REG(glUnmapBuffer);
    REG(glFlushMappedBufferRange);
    register_hle_function("glGetBufferPointerv", hle_glGetBufferPointervOES);
    REG(glDrawBuffers);
    REG(glDrawBuffersEXT);
    REG(glDrawBuffersNV);
    register_hle_function("glDrawBuffersARB", hle_glDrawBuffersEXT);
    REG(glReadBuffer);
    REG(glReadBufferNV);
    REG(glGenQueries);
    REG(glGenQueriesEXT);
    REG(glDeleteQueries);
    REG(glDeleteQueriesEXT);
    REG(glBeginQuery);
    REG(glBeginQueryEXT);
    REG(glEndQuery);
    REG(glEndQueryEXT);
    REG(glGetQueryObjectuiv);
    REG(glGetQueryObjectuivEXT);
    REG(glGetQueryiv);
    REG(glGetQueryivEXT);
    REG(glIsQuery);
    REG(glIsQueryEXT);
    REG(glGenVertexArrays);
    REG(glBindVertexArray);
    REG(glDeleteVertexArrays);
    REG(glIsVertexArray);
    REG(glIsVertexArrayOES);
    REG(glTexStorage2D);
    REG(glTexStorage2DEXT);
    REG(glTexStorage3D);
    REG(glTexStorage3DEXT);
    REG(glRenderbufferStorageMultisample);
    REG(glRenderbufferStorageMultisampleEXT);
    REG(glFramebufferTexture2DMultisampleEXT);
    REG(glBlitFramebuffer);
    REG(glBlitFramebufferEXT);
    register_hle_function("glBlitFramebufferNV", hle_glBlitFramebufferEXT);
    REG(glInvalidateFramebuffer);
    REG(glTexImage3D);
    REG(glTexImage3DOES);
    REG(glTexSubImage3D);
    REG(glTexSubImage3DOES);
    REG(glCompressedTexImage3D);
    REG(glCompressedTexImage3DOES);
    REG(glCompressedTexSubImage3D);
    REG(glCompressedTexSubImage3DOES);
    REG(glGetProgramBinary);
    REG(glProgramBinary);
    REG(glGetStringi);
    REG(eglCreateSyncKHR);
    REG(eglDestroySyncKHR);
    REG(eglClientWaitSyncKHR);
    REG(eglGetSyncAttribKHR);

    // GLES 1.1 fixed-function & OES framebuffer aliases
    REG(glAlphaFunc);
    REG(glClientActiveTexture);
    REG(glColor4f);
    REG(glColorPointer);
    REG(glDisableClientState);
    REG(glEnableClientState);
    REG(glFogf);
    REG(glFogfv);
    REG(glFogx);
    REG(glLightModelf);
    REG(glLightModelfv);
    REG(glLightf);
    REG(glLightfv);
    REG(glLoadIdentity);
    REG(glLoadMatrixf);
    REG(glMaterialf);
    REG(glMaterialfv);
    REG(glMatrixMode);
    REG(glNormalPointer);
    REG(glShadeModel);
    REG(glTexCoordPointer);
    REG(glTexEnvf);
    REG(glTexEnvfv);
    REG(glTexEnvi);
    REG(glVertexPointer);

    register_hle_function("glBindFramebufferOES", hle_glBindFramebuffer);
    register_hle_function("glBindRenderbufferOES", hle_glBindRenderbuffer);
    register_hle_function("glCheckFramebufferStatusOES", hle_glCheckFramebufferStatus);
    register_hle_function("glDeleteFramebuffersOES", hle_glDeleteFramebuffers);
    register_hle_function("glDeleteRenderbuffersOES", hle_glDeleteRenderbuffers);
    register_hle_function("glFramebufferRenderbufferOES", hle_glFramebufferRenderbuffer);
    register_hle_function("glFramebufferTexture2DOES", hle_glFramebufferTexture2D);
    register_hle_function("glGenFramebuffersOES", hle_glGenFramebuffers);
    register_hle_function("glGenRenderbuffersOES", hle_glGenRenderbuffers);
    register_hle_function("glGenerateMipmapOES", hle_glGenerateMipmap);
    register_hle_function("glGetFramebufferAttachmentParameterivOES", hle_glGetFramebufferAttachmentParameteriv);
    register_hle_function("glGetRenderbufferParameterivOES", hle_glGetRenderbufferParameteriv);
    register_hle_function("glRenderbufferStorageOES", hle_glRenderbufferStorage);
#undef REG
}

} // namespace tinydroid32
