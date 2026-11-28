#include "jni_bridge.h"

#include "cpu_thread.h"
#include "guest_mem.h"

#include <android/log.h>
#include <cstring>
#include <mutex>
#include <sys/mman.h>
#include <vector>

#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "TinyDroid32", __VA_ARGS__)

namespace tinydroid32 {

struct HostJniFrame {
    uint64_t x[8];
    uint64_t d[8];
    uint64_t sp_in;
};
static_assert(sizeof(HostJniFrame) == 136, "HostJniFrame size");

namespace {

std::mutex g_tramp_mutex;
uint8_t* g_tramp_page = nullptr;
size_t g_tramp_used = 0;
constexpr size_t TRAMP_PAGE_SIZE = 256 * 1024;
std::vector<std::unique_ptr<JniMethodDesc>> g_descs;

uint64_t host_to_guest_jni(const JniMethodDesc* desc, const HostJniFrame* frame) {
    JNIEnv* env = reinterpret_cast<JNIEnv*>(static_cast<uintptr_t>(frame->x[0]));
    jobject thiz = reinterpret_cast<jobject>(static_cast<uintptr_t>(frame->x[1]));

    push_jni_local_frame();
    uint32_t guest_env = wrap_host_jnienv(env);
    uint32_t guest_thiz = wrap_jobject(env, thiz);

    // Build ARM32 AAPCS arguments (softfp)
    uint32_t regs[4] = {guest_env, guest_thiz, 0, 0};
    int reg_idx = 2;
    std::vector<uint32_t> stack_args;

    auto push_u32 = [&](uint32_t v) {
        if (reg_idx < 4) regs[reg_idx++] = v;
        else stack_args.push_back(v);
    };
    auto push_u64 = [&](uint64_t v) {
        if (reg_idx < 4) {
            if (reg_idx & 1) ++reg_idx; // 8-byte alignment
            if (reg_idx <= 2) {
                regs[reg_idx++] = static_cast<uint32_t>(v);
                regs[reg_idx++] = static_cast<uint32_t>(v >> 32);
                return;
            }
            reg_idx = 4;
        }
        if (stack_args.size() & 1) stack_args.push_back(0); // 8-byte alignment
        stack_args.push_back(static_cast<uint32_t>(v));
        stack_args.push_back(static_cast<uint32_t>(v >> 32));
    };

    int hx = 2; // x2..x7
    int hd = 0; // d0..d7
    const uint64_t* hsp = reinterpret_cast<const uint64_t*>(static_cast<uintptr_t>(frame->sp_in));
    int hsp_idx = 0;

    auto next_host_int = [&]() -> uint64_t {
        if (hx < 8) return frame->x[hx++];
        return hsp[hsp_idx++];
    };
    auto next_host_fp = [&]() -> uint64_t {
        if (hd < 8) return frame->d[hd++];
        return hsp[hsp_idx++];
    };

    // Parse JVM signature "(args)ret"
    const char* p = desc->sig.c_str();
    if (*p == '(') ++p;
    char ret_type = 'V';
    while (*p) {
        if (*p == ')') {
            ++p;
            ret_type = *p ? *p : 'V';
            break;
        }
        char c = *p++;
        if (c == 'L') {
            while (*p && *p != ';') ++p;
            if (*p == ';') ++p;
            jobject obj = reinterpret_cast<jobject>(static_cast<uintptr_t>(next_host_int()));
            push_u32(wrap_jobject(env, obj));
        } else if (c == '[') {
            while (*p == '[') ++p;
            if (*p == 'L') {
                while (*p && *p != ';') ++p;
                if (*p == ';') ++p;
            } else if (*p) {
                ++p;
            }
            jobject obj = reinterpret_cast<jobject>(static_cast<uintptr_t>(next_host_int()));
            push_u32(wrap_jobject(env, obj));
        } else if (c == 'J') {
            push_u64(next_host_int());
        } else if (c == 'D') {
            push_u64(next_host_fp());
        } else if (c == 'F') {
            push_u32(static_cast<uint32_t>(next_host_fp()));
        } else {
            // Z, B, C, S, I
            push_u32(static_cast<uint32_t>(next_host_int()));
        }
    }

    GuestThread* gt = GuestThread::ensure_current();
    uint64_t raw = gt->CallGuest(desc->guest_fn_va, regs,
                                 stack_args.empty() ? nullptr : stack_args.data(),
                                 stack_args.size());

    if (ret_type == 'L' || ret_type == '[') {
        jobject obj = unwrap_jobject(static_cast<uint32_t>(raw));
        jobject ret_local = (obj && env) ? env->NewLocalRef(obj) : nullptr;
        pop_jni_local_frame(env, 0);
        return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(ret_local));
    }
    pop_jni_local_frame(env, 0);
    if (ret_type == 'J' || ret_type == 'D') {
        return raw;
    } else if (ret_type == 'V') {
        return 0;
    } else if (ret_type == 'Z') {
        return (raw & 0xFFu) ? 1 : 0;
    } else if (ret_type == 'B') {
        return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(raw & 0xFFu)));
    } else if (ret_type == 'S') {
        return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int16_t>(raw & 0xFFFFu)));
    } else if (ret_type == 'C') {
        return raw & 0xFFFFu;
    } else {
        // I, F
        return static_cast<uint32_t>(raw);
    }
}

void emit_mov64(std::vector<uint32_t>& code, uint32_t rd, uint64_t val) {
    // movz rd, #(val & 0xFFFF), lsl #0
    code.push_back(0xD2800000u | ((val & 0xFFFFu) << 5) | rd);
    // movk rd, #((val >> 16) & 0xFFFF), lsl #16
    code.push_back(0xF2A00000u | (((val >> 16) & 0xFFFFu) << 5) | rd);
    // movk rd, #((val >> 32) & 0xFFFF), lsl #32
    code.push_back(0xF2C00000u | (((val >> 32) & 0xFFFFu) << 5) | rd);
    // movk rd, #((val >> 48) & 0xFFFF), lsl #48
    code.push_back(0xF2E00000u | (((val >> 48) & 0xFFFFu) << 5) | rd);
}

} // namespace

void* create_jni_trampoline(uint32_t guest_fn_va, const char* sig, bool is_static) {
    std::lock_guard<std::mutex> lock(g_tramp_mutex);
    if (!g_tramp_page) {
        void* p = mmap(nullptr, TRAMP_PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            LOGE("Failed to mmap JNI trampoline page!");
            return nullptr;
        }
        g_tramp_page = static_cast<uint8_t*>(p);
    }

    auto desc = std::make_unique<JniMethodDesc>();
    desc->guest_fn_va = guest_fn_va;
    desc->sig = sig ? sig : "()V";
    desc->is_static = is_static;
    const JniMethodDesc* desc_ptr = desc.get();
    g_descs.push_back(std::move(desc));

    std::vector<uint32_t> code;
    code.reserve(32);
    code.push_back(0x910003E9u); // add x9, sp, #0 (save incoming sp)
    code.push_back(0xD10283FFu); // sub sp, sp, #160
    code.push_back(0xA9007BFDu); // stp x29, x30, [sp, #0]
    code.push_back(0x910003FDu); // mov x29, sp
    code.push_back(0xA90107E0u); // stp x0, x1, [sp, #16]
    code.push_back(0xA9020FE2u); // stp x2, x3, [sp, #32]
    code.push_back(0xA90317E4u); // stp x4, x5, [sp, #48]
    code.push_back(0xA9041FE6u); // stp x6, x7, [sp, #64]
    code.push_back(0x6D0507E0u); // stp d0, d1, [sp, #80]
    code.push_back(0x6D060FE2u); // stp d2, d3, [sp, #96]
    code.push_back(0x6D0717E4u); // stp d4, d5, [sp, #112]
    code.push_back(0x6D081FE6u); // stp d6, d7, [sp, #128]
    code.push_back(0xF9004BE9u); // str x9, [sp, #144]

    emit_mov64(code, 0, reinterpret_cast<uintptr_t>(desc_ptr));
    code.push_back(0x910043E1u); // add x1, sp, #16
    emit_mov64(code, 10, reinterpret_cast<uintptr_t>(&host_to_guest_jni));
    code.push_back(0xD63F0140u); // blr x10
    code.push_back(0x9E670000u); // fmov d0, x0
    code.push_back(0xA9407BFDu); // ldp x29, x30, [sp, #0]
    code.push_back(0x910283FFu); // add sp, sp, #160
    code.push_back(0xD65F03C0u); // ret

    size_t bytes = code.size() * 4;
    if (g_tramp_used + bytes > TRAMP_PAGE_SIZE) {
        LOGE("JNI trampoline page full!");
        return nullptr;
    }
    uint8_t* dst = g_tramp_page + g_tramp_used;
    std::memcpy(dst, code.data(), bytes);
    __builtin___clear_cache(reinterpret_cast<char*>(dst), reinterpret_cast<char*>(dst + bytes));
    g_tramp_used += (bytes + 15) & ~size_t(15);
    return dst;
}

} // namespace tinydroid32
