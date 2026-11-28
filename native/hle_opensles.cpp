#include "cpu_thread.h"
#include "guest_mem.h"

#include <SLES/OpenSLES.h>
#include <SLES/OpenSLES_Android.h>
#include <android/log.h>
#include <cstring>
#include <deque>
#include <dlfcn.h>
#include <mutex>
#include <vector>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "TinyDroid32", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "TinyDroid32", __VA_ARGS__)

namespace tinydroid32 {

void register_hle_data_symbol(const char* name, uint32_t guest_addr);

namespace {

void* g_libsles = nullptr;

inline void* sym_sles(const char* name) {
    if (!g_libsles) g_libsles = dlopen("libOpenSLES.so", RTLD_NOW);
    return g_libsles ? dlsym(g_libsles, name) : nullptr;
}

// 32-bit COM wrapper: guest object is pointer to guest vtable (uint32_t[]), followed by host_obj_id
struct GuestSlCom {
    uint32_t vtable_va;
    uint32_t host_id;
};

struct HostSlObj {
    void* host_itf = nullptr;
    uint32_t bq_cb_va = 0;
    uint32_t bq_ctx_va = 0;
    uint32_t guest_self_va = 0;
};

std::mutex g_sl_mutex;
std::deque<HostSlObj> g_sl_objs = {{}}; // index 0 unused; deque keeps references stable on push_back

uint32_t alloc_sl_com(uint32_t vtable_va, const void* host_itf) {
    if (!host_itf) return 0;
    uint32_t guest_va = guest_alloc_hle_data(sizeof(GuestSlCom), 8);
    uint32_t id = 0;
    {
        std::lock_guard<std::mutex> lock(g_sl_mutex);
        id = static_cast<uint32_t>(g_sl_objs.size());
        HostSlObj obj;
        obj.host_itf = const_cast<void*>(host_itf);
        obj.guest_self_va = guest_va;
        g_sl_objs.push_back(obj);
    }
    GuestSlCom com{vtable_va, id};
    guest_write(guest_va, com);
    return guest_va;
}

void* get_sl_itf(uint32_t guest_va, uint32_t* out_id = nullptr) {
    if (!guest_va) return nullptr;
    GuestSlCom com = guest_read<GuestSlCom>(guest_va);
    std::lock_guard<std::mutex> lock(g_sl_mutex);
    if (com.host_id == 0 || com.host_id >= g_sl_objs.size()) return nullptr;
    if (out_id) *out_id = com.host_id;
    return g_sl_objs[com.host_id].host_itf;
}

uint32_t g_vt_object = 0;
uint32_t g_vt_engine = 0;
uint32_t g_vt_play = 0;
uint32_t g_vt_record = 0;
uint32_t g_vt_bq = 0;
uint32_t g_vt_vol = 0;
uint32_t g_vt_android_config = 0;
uint32_t g_vt_stub = 0;

struct IidEntry {
    const char* name;
    SLInterfaceID host_iid;
    uint32_t guest_ptr_va;
    uint32_t vtable_va;
};

std::vector<IidEntry> g_iid_entries;

static SLInterfaceID map_guest_iid(uint32_t iid32_va) {
    if (!iid32_va) return nullptr;
    const SLInterfaceID_* g = static_cast<const SLInterfaceID_*>(guest_to_host_const(iid32_va));
    if (!g) return nullptr;
    for (const auto& e : g_iid_entries) {
        if (e.host_iid && std::memcmp(g, e.host_iid, sizeof(SLInterfaceID_)) == 0) {
            return e.host_iid;
        }
    }
    return nullptr;
}

static uint32_t vtable_for_iid(SLInterfaceID iid) {
    if (!iid) return g_vt_object;
    for (const auto& e : g_iid_entries) {
        if (e.host_iid == iid) {
            return e.vtable_va;
        }
    }
    return g_vt_object;
}

// ---------- Common stubs ----------
void sl_StubSuccess(GuestThread& t) {
    t.ret_u32(SL_RESULT_SUCCESS);
}

void sl_StubUnsupported(GuestThread& t) {
    t.ret_u32(SL_RESULT_FEATURE_UNSUPPORTED);
}

// ---------- SLObjectItf ----------
void sl_Object_Realize(GuestThread& t) {
    SLObjectItf self = static_cast<SLObjectItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->Realize(self, static_cast<SLboolean>(t.get_reg(1))));
}

void sl_Object_Resume(GuestThread& t) {
    SLObjectItf self = static_cast<SLObjectItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->Resume(self, static_cast<SLboolean>(t.get_reg(1))));
}

void sl_Object_GetState(GuestThread& t) {
    SLObjectItf self = static_cast<SLObjectItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->GetState(self, static_cast<SLuint32*>(guest_to_host(t.get_reg(1)))));
}

void sl_Object_GetInterface(GuestThread& t) {
    SLObjectItf self = static_cast<SLObjectItf>(get_sl_itf(t.get_reg(0)));
    uint32_t iid_va = t.get_reg(1);
    uint32_t out_ptr_va = t.get_reg(2);
    if (!self || !out_ptr_va) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    SLInterfaceID host_iid = map_guest_iid(iid_va);
    if (!host_iid) { t.ret_u32(SL_RESULT_FEATURE_UNSUPPORTED); return; }
    void* host_iface = nullptr;
    SLresult res = (*self)->GetInterface(self, host_iid, &host_iface);
    if (res == SL_RESULT_SUCCESS && host_iface) {
        uint32_t guest_iface = alloc_sl_com(vtable_for_iid(host_iid), host_iface);
        guest_write(out_ptr_va, guest_iface);
    }
    t.ret_u32(res);
}

void sl_Object_Destroy(GuestThread& t) {
    uint32_t guest_va = t.get_reg(0);
    if (!guest_va) return;
    GuestSlCom com = guest_read<GuestSlCom>(guest_va);
    SLObjectItf self = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_sl_mutex);
        if (com.host_id == 0 || com.host_id >= g_sl_objs.size()) return;
        HostSlObj& o = g_sl_objs[com.host_id];
        if (!o.host_itf) return;
        self = static_cast<SLObjectItf>(o.host_itf);
        o.host_itf = nullptr;
        o.bq_cb_va = 0;
        o.bq_ctx_va = 0;
    }
    (*self)->Destroy(self);
}

// ---------- SLEngineItf ----------
struct GuestSLDataSource {
    uint32_t pLocator;
    uint32_t pFormat;
};
struct GuestSLDataSink {
    uint32_t pLocator;
    uint32_t pFormat;
};
struct GuestSLDataLocator_OutputMix {
    uint32_t locatorType;
    uint32_t outputMix;
};
struct GuestSLDataLocator_BufferQueue {
    uint32_t locatorType;
    uint32_t numBuffers;
};
struct GuestSLDataLocator_URI {
    uint32_t locatorType;
    uint32_t URI;
};
struct GuestSLDataLocator_AndroidFD {
    uint32_t locatorType;
    int32_t fd;
    int64_t offset;
    int64_t length;
};

static bool translate_locator(uint32_t loc32_va, void* storage, size_t storage_sz) {
    if (!loc32_va || storage_sz < 64) return false;
    uint32_t type = guest_read<uint32_t>(loc32_va);
    if (type == SL_DATALOCATOR_BUFFERQUEUE || type == SL_DATALOCATOR_ANDROIDSIMPLEBUFFERQUEUE) {
        auto g = guest_read<GuestSLDataLocator_BufferQueue>(loc32_va);
        SLDataLocator_AndroidSimpleBufferQueue h{g.locatorType, g.numBuffers};
        std::memcpy(storage, &h, sizeof(h));
        return true;
    } else if (type == SL_DATALOCATOR_OUTPUTMIX) {
        auto g = guest_read<GuestSLDataLocator_OutputMix>(loc32_va);
        SLObjectItf host_om = static_cast<SLObjectItf>(get_sl_itf(g.outputMix));
        SLDataLocator_OutputMix h{g.locatorType, host_om};
        std::memcpy(storage, &h, sizeof(h));
        return true;
    } else if (type == SL_DATALOCATOR_URI) {
        auto g = guest_read<GuestSLDataLocator_URI>(loc32_va);
        SLDataLocator_URI h{g.locatorType, reinterpret_cast<SLchar*>(guest_str_mut(g.URI))};
        std::memcpy(storage, &h, sizeof(h));
        return true;
    } else if (type == SL_DATALOCATOR_ANDROIDFD) {
        auto g = guest_read<GuestSLDataLocator_AndroidFD>(loc32_va);
        SLDataLocator_AndroidFD h{g.locatorType, g.fd, g.offset, g.length};
        std::memcpy(storage, &h, sizeof(h));
        return true;
    }
    return false;
}

static bool translate_format(uint32_t fmt32_va, void* storage, size_t storage_sz) {
    if (!fmt32_va || storage_sz < 64) return false;
    uint32_t type = guest_read<uint32_t>(fmt32_va);
    if (type == SL_DATAFORMAT_PCM) {
        // SLDataFormat_PCM has all 32-bit fields, identical layout!
        std::memcpy(storage, guest_to_host_const(fmt32_va), sizeof(SLDataFormat_PCM));
        return true;
    } else if (type == SL_DATAFORMAT_MIME) {
        struct GuestMIME { uint32_t formatType; uint32_t mimeType; uint32_t containerType; };
        auto g = guest_read<GuestMIME>(fmt32_va);
        SLDataFormat_MIME h{g.formatType, reinterpret_cast<SLchar*>(guest_str_mut(g.mimeType)), g.containerType};
        std::memcpy(storage, &h, sizeof(h));
        return true;
    }
    return false;
}

static bool build_iid_arrays(uint32_t num_iids, uint32_t iids_va, uint32_t req_va,
                             std::vector<SLInterfaceID>& hiids, std::vector<SLboolean>& hreq) {
    hiids.clear();
    hreq.clear();
    if (num_iids == 0) return true;
    const uint32_t* giids = static_cast<const uint32_t*>(guest_to_host_const(iids_va));
    const SLboolean* greq = static_cast<const SLboolean*>(guest_to_host_const(req_va));
    if (!giids) return false;
    for (uint32_t i = 0; i < num_iids; ++i) {
        SLboolean req = greq ? greq[i] : SL_BOOLEAN_FALSE;
        SLInterfaceID mapped = map_guest_iid(giids[i]);
        if (!mapped) {
            if (req != SL_BOOLEAN_FALSE) {
                LOGE("OpenSL: unmapped required IID at index %u (va=0x%08x)", i, giids[i]);
                return false;
            }
            continue;
        }
        hiids.push_back(mapped);
        hreq.push_back(req);
    }
    return true;
}

void sl_Engine_CreateOutputMix(GuestThread& t) {
    SLEngineItf self = static_cast<SLEngineItf>(get_sl_itf(t.get_reg(0)));
    uint32_t out_va = t.get_reg(1);
    uint32_t num_iids = t.get_reg(2);
    uint32_t iids_va = t.get_reg(3);
    uint32_t req_va = guest_read<uint32_t>(t.get_sp());
    if (!self || !out_va) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }

    std::vector<SLInterfaceID> hiids;
    std::vector<SLboolean> hreq;
    if (!build_iid_arrays(num_iids, iids_va, req_va, hiids, hreq)) {
        t.ret_u32(SL_RESULT_FEATURE_UNSUPPORTED);
        return;
    }

    SLObjectItf host_om = nullptr;
    SLresult res = (*self)->CreateOutputMix(self, &host_om,
                                            static_cast<SLuint32>(hiids.size()),
                                            hiids.empty() ? nullptr : hiids.data(),
                                            hreq.empty() ? nullptr : hreq.data());
    if (res == SL_RESULT_SUCCESS && host_om) {
        guest_write(out_va, alloc_sl_com(g_vt_object, host_om));
    }
    t.ret_u32(res);
}

void sl_Engine_CreateAudioPlayer(GuestThread& t) {
    SLEngineItf self = static_cast<SLEngineItf>(get_sl_itf(t.get_reg(0)));
    uint32_t out_va = t.get_reg(1);
    uint32_t src_va = t.get_reg(2);
    uint32_t snk_va = t.get_reg(3);
    uint32_t num_iids = guest_read<uint32_t>(t.get_sp() + 0);
    uint32_t iids_va = guest_read<uint32_t>(t.get_sp() + 4);
    uint32_t req_va = guest_read<uint32_t>(t.get_sp() + 8);
    if (!self || !out_va || !src_va || !snk_va) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }

    GuestSLDataSource gsrc = guest_read<GuestSLDataSource>(src_va);
    GuestSLDataSink gsnk = guest_read<GuestSLDataSink>(snk_va);

    alignas(16) uint8_t src_loc[64]{}, src_fmt[64]{}, snk_loc[64]{}, snk_fmt[64]{};
    bool has_src_loc = translate_locator(gsrc.pLocator, src_loc, sizeof(src_loc));
    bool has_src_fmt = translate_format(gsrc.pFormat, src_fmt, sizeof(src_fmt));
    bool has_snk_loc = translate_locator(gsnk.pLocator, snk_loc, sizeof(snk_loc));
    bool has_snk_fmt = translate_format(gsnk.pFormat, snk_fmt, sizeof(snk_fmt));

    SLDataSource hsrc{has_src_loc ? src_loc : nullptr, has_src_fmt ? src_fmt : nullptr};
    SLDataSink hsnk{has_snk_loc ? snk_loc : nullptr, has_snk_fmt ? snk_fmt : nullptr};

    std::vector<SLInterfaceID> hiids;
    std::vector<SLboolean> hreq;
    if (!build_iid_arrays(num_iids, iids_va, req_va, hiids, hreq)) {
        t.ret_u32(SL_RESULT_FEATURE_UNSUPPORTED);
        return;
    }

    SLObjectItf host_ap = nullptr;
    SLresult res = (*self)->CreateAudioPlayer(self, &host_ap, &hsrc, &hsnk,
                                              static_cast<SLuint32>(hiids.size()),
                                              hiids.empty() ? nullptr : hiids.data(),
                                              hreq.empty() ? nullptr : hreq.data());
    LOGI("OpenSL: CreateAudioPlayer -> res=%u (iids=%zu)", res, hiids.size());
    if (res == SL_RESULT_SUCCESS && host_ap) {
        guest_write(out_va, alloc_sl_com(g_vt_object, host_ap));
    }
    t.ret_u32(res);
}

// ---------- SLPlayItf ----------
void sl_Play_SetPlayState(GuestThread& t) {
    SLPlayItf self = static_cast<SLPlayItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->SetPlayState(self, t.get_reg(1)));
}

void sl_Play_GetPlayState(GuestThread& t) {
    SLPlayItf self = static_cast<SLPlayItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->GetPlayState(self, static_cast<SLuint32*>(guest_to_host(t.get_reg(1)))));
}

void sl_Play_GetDuration(GuestThread& t) {
    SLPlayItf self = static_cast<SLPlayItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->GetDuration(self, static_cast<SLmillisecond*>(guest_to_host(t.get_reg(1)))));
}

void sl_Play_GetPosition(GuestThread& t) {
    SLPlayItf self = static_cast<SLPlayItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->GetPosition(self, static_cast<SLmillisecond*>(guest_to_host(t.get_reg(1)))));
}

// ---------- SLRecordItf ----------
void sl_Record_SetRecordState(GuestThread& t) {
    SLRecordItf self = static_cast<SLRecordItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->SetRecordState(self, t.get_reg(1)));
}

void sl_Record_GetRecordState(GuestThread& t) {
    SLRecordItf self = static_cast<SLRecordItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->GetRecordState(self, static_cast<SLuint32*>(guest_to_host(t.get_reg(1)))));
}

void sl_Record_SetDurationLimit(GuestThread& t) {
    SLRecordItf self = static_cast<SLRecordItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->SetDurationLimit(self, static_cast<SLmillisecond>(t.get_reg(1))));
}

void sl_Record_GetPosition(GuestThread& t) {
    SLRecordItf self = static_cast<SLRecordItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->GetPosition(self, static_cast<SLmillisecond*>(guest_to_host(t.get_reg(1)))));
}

// ---------- SLVolumeItf ----------
void sl_Volume_SetVolumeLevel(GuestThread& t) {
    SLVolumeItf self = static_cast<SLVolumeItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->SetVolumeLevel(self, static_cast<SLmillibel>(static_cast<int32_t>(t.get_reg(1)))));
}

void sl_Volume_GetVolumeLevel(GuestThread& t) {
    SLVolumeItf self = static_cast<SLVolumeItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->GetVolumeLevel(self, static_cast<SLmillibel*>(guest_to_host(t.get_reg(1)))));
}

void sl_Volume_GetMaxVolumeLevel(GuestThread& t) {
    SLVolumeItf self = static_cast<SLVolumeItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->GetMaxVolumeLevel(self, static_cast<SLmillibel*>(guest_to_host(t.get_reg(1)))));
}

void sl_Volume_SetMute(GuestThread& t) {
    SLVolumeItf self = static_cast<SLVolumeItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->SetMute(self, static_cast<SLboolean>(t.get_reg(1))));
}

void sl_Volume_GetMute(GuestThread& t) {
    SLVolumeItf self = static_cast<SLVolumeItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->GetMute(self, static_cast<SLboolean*>(guest_to_host(t.get_reg(1)))));
}

// ---------- SLAndroidConfigurationItf ----------
void sl_AndroidConfig_SetConfiguration(GuestThread& t) {
    SLAndroidConfigurationItf self = static_cast<SLAndroidConfigurationItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    const SLchar* key = reinterpret_cast<const SLchar*>(guest_str(t.get_reg(1)));
    const void* val = guest_to_host_const(t.get_reg(2));
    SLuint32 sz = t.get_reg(3);
    t.ret_u32((*self)->SetConfiguration(self, key, val, sz));
}

void sl_AndroidConfig_GetConfiguration(GuestThread& t) {
    SLAndroidConfigurationItf self = static_cast<SLAndroidConfigurationItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    const SLchar* key = reinterpret_cast<const SLchar*>(guest_str(t.get_reg(1)));
    SLuint32* psz = static_cast<SLuint32*>(guest_to_host(t.get_reg(2)));
    void* val = guest_to_host(t.get_reg(3));
    t.ret_u32((*self)->GetConfiguration(self, key, psz, val));
}

// ---------- SLBufferQueueItf ----------
static void host_bq_trampoline(SLAndroidSimpleBufferQueueItf, void* ctx) {
    uint32_t id = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(ctx));
    uint32_t cb_va = 0, cb_ctx = 0, self_va = 0;
    {
        std::lock_guard<std::mutex> lock(g_sl_mutex);
        if (id > 0 && id < g_sl_objs.size() && g_sl_objs[id].host_itf) {
            cb_va = g_sl_objs[id].bq_cb_va;
            cb_ctx = g_sl_objs[id].bq_ctx_va;
            self_va = g_sl_objs[id].guest_self_va;
        }
    }
    if (cb_va) {
        GuestThread* gt = GuestThread::ensure_current();
        uint32_t regs[4] = {self_va, cb_ctx, 0, 0};
        gt->CallGuest(cb_va, regs);
    }
}

void sl_BQ_Enqueue(GuestThread& t) {
    SLAndroidSimpleBufferQueueItf self = static_cast<SLAndroidSimpleBufferQueueItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->Enqueue(self, guest_to_host_const(t.get_reg(1)), t.get_reg(2)));
}

void sl_BQ_Clear(GuestThread& t) {
    SLAndroidSimpleBufferQueueItf self = static_cast<SLAndroidSimpleBufferQueueItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    t.ret_u32((*self)->Clear(self));
}

void sl_BQ_GetState(GuestThread& t) {
    SLAndroidSimpleBufferQueueItf self = static_cast<SLAndroidSimpleBufferQueueItf>(get_sl_itf(t.get_reg(0)));
    if (!self) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    // SLBufferQueueState is { uint32_t count; uint32_t playIndex; } (8 bytes, identical)
    t.ret_u32((*self)->GetState(self, static_cast<SLAndroidSimpleBufferQueueState*>(guest_to_host(t.get_reg(1)))));
}

void sl_BQ_RegisterCallback(GuestThread& t) {
    uint32_t guest_va = t.get_reg(0);
    if (!guest_va) { t.ret_u32(SL_RESULT_PARAMETER_INVALID); return; }
    GuestSlCom com = guest_read<GuestSlCom>(guest_va);
    uint32_t cb_va = t.get_reg(1);
    uint32_t cb_ctx = t.get_reg(2);
    SLAndroidSimpleBufferQueueItf self = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_sl_mutex);
        if (com.host_id == 0 || com.host_id >= g_sl_objs.size() || !g_sl_objs[com.host_id].host_itf) {
            t.ret_u32(SL_RESULT_PARAMETER_INVALID);
            return;
        }
        HostSlObj& o = g_sl_objs[com.host_id];
        self = static_cast<SLAndroidSimpleBufferQueueItf>(o.host_itf);
        o.bq_cb_va = cb_va;
        o.bq_ctx_va = cb_ctx;
    }
    if (cb_va) {
        t.ret_u32((*self)->RegisterCallback(self, host_bq_trampoline, reinterpret_cast<void*>(static_cast<uintptr_t>(com.host_id))));
    } else {
        t.ret_u32((*self)->RegisterCallback(self, nullptr, nullptr));
    }
}

// ---------- slCreateEngine ----------
void hle_slCreateEngine(GuestThread& t) {
    using Fn = SLresult (*)(SLObjectItf*, SLuint32, const SLEngineOption*, SLuint32, const SLInterfaceID*, const SLboolean*);
    static auto fn = reinterpret_cast<Fn>(sym_sles("slCreateEngine"));
    if (!fn) { t.ret_u32(SL_RESULT_FEATURE_UNSUPPORTED); return; }
    uint32_t out_va = t.get_reg(0);
    SLObjectItf host_eng = nullptr;
    SLresult res = fn(&host_eng, 0, nullptr, 0, nullptr, nullptr);
    if (res == SL_RESULT_SUCCESS && host_eng) {
        guest_write(out_va, alloc_sl_com(g_vt_object, host_eng));
    }
    t.ret_u32(res);
}

uint32_t make_vtable(std::initializer_list<uint32_t> fns) {
    uint32_t va = guest_alloc_hle_data(static_cast<uint32_t>(fns.size() * 4), 4);
    uint32_t i = 0;
    for (uint32_t f : fns) {
        guest_write(va + i * 4, f);
        ++i;
    }
    return va;
}

void register_iid_sym(const char* name, uint32_t vtable_va) {
    const SLInterfaceID* sym = static_cast<const SLInterfaceID*>(sym_sles(name));
    if (!sym || !*sym) return;
    uint32_t struct_va = guest_alloc_hle_data(sizeof(SLInterfaceID_), 4);
    std::memcpy(guest_to_host(struct_va), *sym, sizeof(SLInterfaceID_));
    // Note: in C, SL_IID_* is `const SLInterfaceID SL_IID_*` (a pointer variable!).
    uint32_t ptr_va = guest_alloc_hle_data(4, 4);
    guest_write(ptr_va, struct_va);
    register_hle_data_symbol(name, ptr_va);
    g_iid_entries.push_back({name, *sym, ptr_va, vtable_va});
}

} // namespace

void register_hle_opensles() {
    uint32_t stub = register_hle_function("__sl_stub_success", sl_StubSuccess);
    uint32_t stub_unsupported = register_hle_function("__sl_stub_unsupported", sl_StubUnsupported);

    g_vt_object = make_vtable({
        register_hle_function("__sl_Object_Realize", sl_Object_Realize),
        register_hle_function("__sl_Object_Resume", sl_Object_Resume),
        register_hle_function("__sl_Object_GetState", sl_Object_GetState),
        register_hle_function("__sl_Object_GetInterface", sl_Object_GetInterface),
        stub, // RegisterCallback
        stub, // AbortAsyncOperation
        register_hle_function("__sl_Object_Destroy", sl_Object_Destroy),
        stub, // SetPriority
        stub, // GetPriority
        stub, // SetLossOfControlInterfaces
    });

    g_vt_engine = make_vtable({
        stub, // CreateLEDDevice
        stub, // CreateVibraDevice
        register_hle_function("__sl_Engine_CreateAudioPlayer", sl_Engine_CreateAudioPlayer),
        stub, // CreateAudioRecorder
        stub, // CreateMidiPlayer
        stub, // CreateListener
        stub, // Create3DGroup
        register_hle_function("__sl_Engine_CreateOutputMix", sl_Engine_CreateOutputMix),
        stub, // CreateMetadataExtractor
        stub, // CreateExtensionObject
        stub, // QueryNumSupportedInterfaces
        stub, // QuerySupportedInterfaces
        stub, // QueryNumSupportedExtensions
        stub, // QuerySupportedExtension
        stub, // IsExtensionSupported
    });

    g_vt_play = make_vtable({
        register_hle_function("__sl_Play_SetPlayState", sl_Play_SetPlayState),
        register_hle_function("__sl_Play_GetPlayState", sl_Play_GetPlayState),
        register_hle_function("__sl_Play_GetDuration", sl_Play_GetDuration),
        register_hle_function("__sl_Play_GetPosition", sl_Play_GetPosition),
        stub, stub, stub, stub, stub, stub, stub, stub, // 12 slots total
    });

    g_vt_record = make_vtable({
        register_hle_function("__sl_Record_SetRecordState", sl_Record_SetRecordState),
        register_hle_function("__sl_Record_GetRecordState", sl_Record_GetRecordState),
        register_hle_function("__sl_Record_SetDurationLimit", sl_Record_SetDurationLimit),
        register_hle_function("__sl_Record_GetPosition", sl_Record_GetPosition),
        stub, stub, stub, stub, stub, stub, stub, stub, // 12 slots total
    });

    g_vt_bq = make_vtable({
        register_hle_function("__sl_BQ_Enqueue", sl_BQ_Enqueue),
        register_hle_function("__sl_BQ_Clear", sl_BQ_Clear),
        register_hle_function("__sl_BQ_GetState", sl_BQ_GetState),
        register_hle_function("__sl_BQ_RegisterCallback", sl_BQ_RegisterCallback),
    });

    g_vt_vol = make_vtable({
        register_hle_function("__sl_Volume_SetVolumeLevel", sl_Volume_SetVolumeLevel),
        register_hle_function("__sl_Volume_GetVolumeLevel", sl_Volume_GetVolumeLevel),
        register_hle_function("__sl_Volume_GetMaxVolumeLevel", sl_Volume_GetMaxVolumeLevel),
        register_hle_function("__sl_Volume_SetMute", sl_Volume_SetMute),
        register_hle_function("__sl_Volume_GetMute", sl_Volume_GetMute),
        stub, stub, stub, stub, // 9 slots total
    });

    g_vt_android_config = make_vtable({
        register_hle_function("__sl_AndroidConfig_SetConfiguration", sl_AndroidConfig_SetConfiguration),
        register_hle_function("__sl_AndroidConfig_GetConfiguration", sl_AndroidConfig_GetConfiguration),
        stub_unsupported, // AcquireJavaProxy
        stub_unsupported, // ReleaseJavaProxy
    });

    g_vt_stub = make_vtable({
        stub, stub, stub, stub, stub, stub, stub, stub,
        stub, stub, stub, stub, stub, stub, stub, stub,
    });

    g_iid_entries.clear();
    register_iid_sym("SL_IID_ENGINE", g_vt_engine);
    register_iid_sym("SL_IID_PLAY", g_vt_play);
    register_iid_sym("SL_IID_RECORD", g_vt_record);
    register_iid_sym("SL_IID_BUFFERQUEUE", g_vt_bq);
    register_iid_sym("SL_IID_ANDROIDSIMPLEBUFFERQUEUE", g_vt_bq);
    register_iid_sym("SL_IID_ANDROIDCONFIGURATION", g_vt_android_config);
    register_iid_sym("SL_IID_VOLUME", g_vt_vol);
    register_iid_sym("SL_IID_OUTPUTMIX", g_vt_object);

    // Optional secondary OpenSL ES interfaces
    for (const char* opt : {
             "SL_IID_SEEK",
             "SL_IID_MUTESOLO",
             "SL_IID_PLAYBACKRATE",
             "SL_IID_EFFECTSEND",
             "SL_IID_ENVIRONMENTALREVERB",
             "SL_IID_PRESETREVERB",
             "SL_IID_METADATAEXTRACTION",
         }) {
        register_iid_sym(opt, g_vt_stub);
    }

    register_hle_function("slCreateEngine", hle_slCreateEngine);
}

} // namespace tinydroid32
