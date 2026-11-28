#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <string>
#include <sys/types.h>

#include "guest_mem.h"

namespace Dynarmic::A32 {
class Jit;
}
namespace Dynarmic {
class ExclusiveMonitor;
}

namespace tinydroid32 {

class GuestThread;
using HleHandler = void (*)(GuestThread& t);

// Global HLE dispatch registration
uint32_t register_hle_function(const char* name, HleHandler fn);
uint32_t find_hle_thunk(const char* name);

// Thread-safe Dynarmic JIT cache invalidation for self-modifying code / Mono JIT
void invalidate_jit_cache_range(uint32_t start, uint32_t len);

// Cooperative guest signal table (for Boehm GC / Mono signal chaining)
struct GuestSigAction {
    uint32_t handler_va = 0;
    uint32_t mask = 0;
    uint32_t flags = 0;
    uint32_t restorer = 0;
};
void set_guest_sigaction(int sig, const GuestSigAction& act, GuestSigAction* old_out);
void get_guest_sigaction(int sig, GuestSigAction* out);
int send_guest_signal_by_tid(uint32_t guest_tid, int sig);
int send_guest_signal_by_os_tid(int os_tid, int sig);
GuestThread* find_guest_thread_by_tid(uint32_t guest_tid);

// Symbol lookup callback for crash diagnostics (implemented by elf32_loader)
using CrashSymbolLookupFn = std::string (*)(uint32_t addr);
void set_crash_symbol_lookup(CrashSymbolLookupFn fn);

class GuestThread {
public:
    GuestThread();
    ~GuestThread();

    GuestThread(const GuestThread&) = delete;
    GuestThread& operator=(const GuestThread&) = delete;

    static GuestThread* current();
    static GuestThread* ensure_current();

    uint64_t CallGuest(uint32_t pc, const uint32_t* regs_r0_r3,
                       const uint32_t* stack_args = nullptr, size_t stack_count = 0);

    // Register accessors for HLE handlers
    uint32_t get_reg(int idx) const;
    void     set_reg(int idx, uint32_t val);
    uint32_t get_sp() const { return get_reg(13); }
    void     set_sp(uint32_t v) { set_reg(13, v); }
    uint32_t get_lr() const { return get_reg(14); }
    void     set_lr(uint32_t v) { set_reg(14, v); }
    uint32_t get_pc() const { return get_reg(15); }
    void     set_pc(uint32_t v);
    uint32_t get_cpsr() const;
    void     set_cpsr(uint32_t v);

    uint32_t get_s_reg(int idx) const;
    void     set_s_reg(int idx, uint32_t val);
    uint64_t get_d_reg(int idx) const;
    void     set_d_reg(int idx, uint64_t val);

    // Return helpers for HLE functions
    void ret_u32(uint32_t v) { set_reg(0, v); }
    void ret_s32(int32_t v) { set_reg(0, static_cast<uint32_t>(v)); }
    void ret_u64(uint64_t v) {
        set_reg(0, static_cast<uint32_t>(v));
        set_reg(1, static_cast<uint32_t>(v >> 32));
    }
    void ret_f32(float v) {
        uint32_t bits;
        __builtin_memcpy(&bits, &v, 4);
        set_reg(0, bits); // softfp
    }
    void ret_f64(double v) {
        uint64_t bits;
        __builtin_memcpy(&bits, &v, 8);
        ret_u64(bits); // softfp
    }

    // Set true by longjmp to prevent CallSVC from overwriting PC with LR
    void mark_pc_overridden() { pc_overridden_ = true; }

    uint32_t tls_base() const { return slot_ ? slot_->tls_base : 0; }
    uint32_t stack_base() const { return slot_ ? slot_->stack_base : 0; }
    uint32_t stack_top() const { return slot_ ? slot_->stack_top : 0; }
    int      slot_id() const { return slot_ ? slot_->slot_id : -1; }
    uint32_t& guest_errno_ref() { return guest_errno_; }

    uint32_t guest_tid() const { return guest_tid_; }
    void     set_guest_tid(uint32_t tid) { guest_tid_ = tid; }
    pid_t    os_tid() const { return os_tid_; }

    void sync_jit_cache();
    bool has_pending_unmasked_signals() const;
    void deliver_pending_signals(uint32_t mask_override, bool use_override);
    int  sigsuspend_wait(uint32_t temp_mask);
    uint32_t swap_sig_mask(int how, uint32_t new_set, bool has_new);

    void Halt();
    void DumpCrash(const char* reason, uint32_t pc);

    struct Impl;
private:
    std::unique_ptr<Impl> impl_;
    ThreadSlot* slot_ = nullptr;
    uint32_t guest_errno_ = 0;
    bool pc_overridden_ = false;
    uint32_t guest_tid_ = 0;
    pid_t os_tid_ = 0;
    pthread_t host_pthread_{};
    std::atomic<uint64_t> pending_signals_{0};
    uint32_t sig_mask_ = 0;
    std::mutex sig_mtx_;
    std::condition_variable sig_cv_;
    int signal_depth_ = 0;
    uint64_t last_inval_epoch_ = 0;

    friend struct Impl;
    friend int send_guest_signal_impl(GuestThread* target, int sig);
};

Dynarmic::ExclusiveMonitor& get_global_monitor();

} // namespace tinydroid32
