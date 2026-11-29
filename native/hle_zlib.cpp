#include "cpu_thread.h"
#include "guest_mem.h"

#include <android/log.h>
#include <atomic>
#include <cstring>
#include <dlfcn.h>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <zlib.h>

#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "TinyDroid32", __VA_ARGS__)

namespace tinydroid32 {

namespace {

void* g_libz = nullptr;
inline void* sym_z(const char* name) {
    if (!g_libz) g_libz = dlopen("libz.so", RTLD_NOW);
    return g_libz ? dlsym(g_libz, name) : nullptr;
}

// 32-bit z_stream layout (ARM32 Bionic/zlib: 56 bytes)
struct GuestZStream {
    uint32_t next_in;
    uint32_t avail_in;
    uint32_t total_in;
    uint32_t next_out;
    uint32_t avail_out;
    uint32_t total_out;
    uint32_t msg;
    uint32_t state;
    uint32_t zalloc;
    uint32_t zfree;
    uint32_t opaque;
    int32_t  data_type;
    uint32_t adler;
    uint32_t reserved;
};
static_assert(sizeof(GuestZStream) == 56, "GuestZStream size mismatch");

std::mutex g_z_mtx;
std::unordered_map<uint32_t, std::unique_ptr<z_stream>> g_zstreams;

static z_stream* get_or_create_zstream(uint32_t guest_va) {
    if (!guest_va) return nullptr;
    std::lock_guard<std::mutex> lock(g_z_mtx);
    auto& ptr = g_zstreams[guest_va];
    if (!ptr) {
        ptr = std::make_unique<z_stream>();
        std::memset(ptr.get(), 0, sizeof(z_stream));
    }
    return ptr.get();
}

static void sync_in_zstream(uint32_t guest_va, z_stream* zs) {
    GuestZStream g = guest_read<GuestZStream>(guest_va);
    zs->next_in = reinterpret_cast<Bytef*>(guest_to_host(g.next_in));
    zs->avail_in = g.avail_in;
    zs->total_in = g.total_in;
    zs->next_out = reinterpret_cast<Bytef*>(guest_to_host(g.next_out));
    zs->avail_out = g.avail_out;
    zs->total_out = g.total_out;
    zs->data_type = g.data_type;
    zs->adler = g.adler;
}

static void sync_out_zstream(uint32_t guest_va, const z_stream* zs) {
    GuestZStream g = guest_read<GuestZStream>(guest_va);
    g.next_in = host_to_guest(zs->next_in);
    g.avail_in = zs->avail_in;
    g.total_in = static_cast<uint32_t>(zs->total_in);
    g.next_out = host_to_guest(zs->next_out);
    g.avail_out = zs->avail_out;
    g.total_out = static_cast<uint32_t>(zs->total_out);
    g.msg = zs->msg ? guest_intern_string(zs->msg) : 0;
    g.state = zs->state ? 0x5A4C4942u : 0u;
    g.data_type = zs->data_type;
    g.adler = static_cast<uint32_t>(zs->adler);
    guest_write(guest_va, g);
}

void hle_crc32(GuestThread& t) {
    using Fn = uLong (*)(uLong, const Bytef*, uInt);
    static auto fn = reinterpret_cast<Fn>(sym_z("crc32"));
    uLong crc = static_cast<uLong>(t.get_reg(0));
    const Bytef* buf = static_cast<const Bytef*>(guest_to_host_const(t.get_reg(1)));
    uInt len = static_cast<uInt>(t.get_reg(2));
    t.ret_u32(fn ? static_cast<uint32_t>(fn(crc, buf, len)) : 0);
}

void hle_adler32(GuestThread& t) {
    using Fn = uLong (*)(uLong, const Bytef*, uInt);
    static auto fn = reinterpret_cast<Fn>(sym_z("adler32"));
    uLong adl = static_cast<uLong>(t.get_reg(0));
    const Bytef* buf = static_cast<const Bytef*>(guest_to_host_const(t.get_reg(1)));
    uInt len = static_cast<uInt>(t.get_reg(2));
    t.ret_u32(fn ? static_cast<uint32_t>(fn(adl, buf, len)) : 0);
}

void hle_inflateInit_(GuestThread& t) {
    using Fn = int (*)(z_streamp, const char*, int);
    using EndFn = int (*)(z_streamp);
    static auto fn = reinterpret_cast<Fn>(sym_z("inflateInit_"));
    static auto end_fn = reinterpret_cast<EndFn>(sym_z("inflateEnd"));
    uint32_t va = t.get_reg(0);
    z_stream* zs = get_or_create_zstream(va);
    if (!fn || !zs) { t.ret_s32(Z_STREAM_ERROR); return; }
    if (zs->state && end_fn) end_fn(zs);
    std::memset(zs, 0, sizeof(z_stream));
    sync_in_zstream(va, zs);
    int r = fn(zs, ZLIB_VERSION, static_cast<int>(sizeof(z_stream)));
    sync_out_zstream(va, zs);
    t.ret_s32(r);
}

void hle_inflateInit2_(GuestThread& t) {
    using Fn = int (*)(z_streamp, int, const char*, int);
    using EndFn = int (*)(z_streamp);
    static auto fn = reinterpret_cast<Fn>(sym_z("inflateInit2_"));
    static auto end_fn = reinterpret_cast<EndFn>(sym_z("inflateEnd"));
    uint32_t va = t.get_reg(0);
    int wbits = static_cast<int>(t.get_reg(1));
    z_stream* zs = get_or_create_zstream(va);
    if (!fn || !zs) { t.ret_s32(Z_STREAM_ERROR); return; }
    if (zs->state && end_fn) end_fn(zs);
    std::memset(zs, 0, sizeof(z_stream));
    sync_in_zstream(va, zs);
    int r = fn(zs, wbits, ZLIB_VERSION, static_cast<int>(sizeof(z_stream)));
    sync_out_zstream(va, zs);
    t.ret_s32(r);
}

void hle_inflate(GuestThread& t) {
    using Fn = int (*)(z_streamp, int);
    static auto fn = reinterpret_cast<Fn>(sym_z("inflate"));
    static std::atomic<int> err_logs{0};
    uint32_t va = t.get_reg(0);
    int flush = static_cast<int>(t.get_reg(1));
    z_stream* zs = get_or_create_zstream(va);
    if (!fn || !zs) { t.ret_s32(Z_STREAM_ERROR); return; }
    sync_in_zstream(va, zs);
    int r = fn(zs, flush);
    if (r != Z_OK && r != Z_STREAM_END && err_logs.fetch_add(1) < 8) {
        LOGE("hle_inflate error r=%d msg=%s va=0x%08x next_in=0x%08x avail_in=%u avail_out=%u total_in=%lu total_out=%lu",
             r, zs->msg ? zs->msg : "<null>", va, host_to_guest(zs->next_in),
             zs->avail_in, zs->avail_out, static_cast<unsigned long>(zs->total_in),
             static_cast<unsigned long>(zs->total_out));
    }
    sync_out_zstream(va, zs);
    t.ret_s32(r);
}

void hle_inflateReset(GuestThread& t) {
    using Fn = int (*)(z_streamp);
    static auto fn = reinterpret_cast<Fn>(sym_z("inflateReset"));
    uint32_t va = t.get_reg(0);
    z_stream* zs = get_or_create_zstream(va);
    if (!fn || !zs) { t.ret_s32(Z_STREAM_ERROR); return; }
    int r = fn(zs);
    sync_out_zstream(va, zs);
    t.ret_s32(r);
}

void hle_inflateEnd(GuestThread& t) {
    using Fn = int (*)(z_streamp);
    static auto fn = reinterpret_cast<Fn>(sym_z("inflateEnd"));
    uint32_t va = t.get_reg(0);
    std::unique_ptr<z_stream> zs;
    {
        std::lock_guard<std::mutex> lock(g_z_mtx);
        auto it = g_zstreams.find(va);
        if (it != g_zstreams.end()) {
            zs = std::move(it->second);
            g_zstreams.erase(it);
        }
    }
    if (!fn || !zs) { t.ret_s32(Z_OK); return; }
    int r = fn(zs.get());
    t.ret_s32(r);
}

void hle_deflateInit_(GuestThread& t) {
    using Fn = int (*)(z_streamp, int, const char*, int);
    using EndFn = int (*)(z_streamp);
    static auto fn = reinterpret_cast<Fn>(sym_z("deflateInit_"));
    static auto end_fn = reinterpret_cast<EndFn>(sym_z("deflateEnd"));
    uint32_t va = t.get_reg(0);
    int level = static_cast<int>(t.get_reg(1));
    z_stream* zs = get_or_create_zstream(va);
    if (!fn || !zs) { t.ret_s32(Z_STREAM_ERROR); return; }
    if (zs->state && end_fn) end_fn(zs);
    std::memset(zs, 0, sizeof(z_stream));
    sync_in_zstream(va, zs);
    int r = fn(zs, level, ZLIB_VERSION, static_cast<int>(sizeof(z_stream)));
    sync_out_zstream(va, zs);
    t.ret_s32(r);
}

void hle_deflateInit2_(GuestThread& t) {
    using Fn = int (*)(z_streamp, int, int, int, int, int, const char*, int);
    using EndFn = int (*)(z_streamp);
    static auto fn = reinterpret_cast<Fn>(sym_z("deflateInit2_"));
    static auto end_fn = reinterpret_cast<EndFn>(sym_z("deflateEnd"));
    uint32_t va = t.get_reg(0);
    int level = static_cast<int>(t.get_reg(1));
    int method = static_cast<int>(t.get_reg(2));
    int wbits = static_cast<int>(t.get_reg(3));
    uint32_t sp = t.get_sp();
    int memLevel = static_cast<int>(guest_read<uint32_t>(sp + 0));
    int strategy = static_cast<int>(guest_read<uint32_t>(sp + 4));
    z_stream* zs = get_or_create_zstream(va);
    if (!fn || !zs) { t.ret_s32(Z_STREAM_ERROR); return; }
    if (zs->state && end_fn) end_fn(zs);
    std::memset(zs, 0, sizeof(z_stream));
    sync_in_zstream(va, zs);
    int r = fn(zs, level, method, wbits, memLevel, strategy, ZLIB_VERSION, static_cast<int>(sizeof(z_stream)));
    sync_out_zstream(va, zs);
    t.ret_s32(r);
}

void hle_deflate(GuestThread& t) {
    using Fn = int (*)(z_streamp, int);
    static auto fn = reinterpret_cast<Fn>(sym_z("deflate"));
    uint32_t va = t.get_reg(0);
    int flush = static_cast<int>(t.get_reg(1));
    z_stream* zs = get_or_create_zstream(va);
    if (!fn || !zs) { t.ret_s32(Z_STREAM_ERROR); return; }
    sync_in_zstream(va, zs);
    int r = fn(zs, flush);
    sync_out_zstream(va, zs);
    t.ret_s32(r);
}

void hle_deflateReset(GuestThread& t) {
    using Fn = int (*)(z_streamp);
    static auto fn = reinterpret_cast<Fn>(sym_z("deflateReset"));
    uint32_t va = t.get_reg(0);
    z_stream* zs = get_or_create_zstream(va);
    if (!fn || !zs) { t.ret_s32(Z_STREAM_ERROR); return; }
    int r = fn(zs);
    sync_out_zstream(va, zs);
    t.ret_s32(r);
}

void hle_deflateEnd(GuestThread& t) {
    using Fn = int (*)(z_streamp);
    static auto fn = reinterpret_cast<Fn>(sym_z("deflateEnd"));
    uint32_t va = t.get_reg(0);
    std::unique_ptr<z_stream> zs;
    {
        std::lock_guard<std::mutex> lock(g_z_mtx);
        auto it = g_zstreams.find(va);
        if (it != g_zstreams.end()) {
            zs = std::move(it->second);
            g_zstreams.erase(it);
        }
    }
    if (!fn || !zs) { t.ret_s32(Z_OK); return; }
    int r = fn(zs.get());
    t.ret_s32(r);
}

} // namespace

void register_hle_zlib() {
#define REG(name) register_hle_function(#name, hle_##name)
    REG(crc32);
    REG(adler32);
    REG(inflateInit_);
    REG(inflateInit2_);
    REG(inflate);
    REG(inflateReset);
    REG(inflateEnd);
    REG(deflateInit_);
    REG(deflateInit2_);
    REG(deflate);
    REG(deflateReset);
    REG(deflateEnd);
#undef REG
}

} // namespace tinydroid32
