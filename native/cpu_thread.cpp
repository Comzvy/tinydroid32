#include "cpu_thread.h"

#include <algorithm>
#include <android/log.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <time.h>
#include <unistd.h>
#include <vector>

#include "dynarmic/interface/A32/a32.h"
#include "dynarmic/interface/A32/config.h"
#include "dynarmic/interface/A32/coprocessor.h"
#include "dynarmic/interface/exclusive_monitor.h"
#include "dynarmic/interface/halt_reason.h"

#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "TinyDroid32", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "TinyDroid32", __VA_ARGS__)
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "TinyDroid32", __VA_ARGS__)

namespace tinydroid32 {

namespace {

std::mutex g_hle_mutex;
struct HleEntry {
    std::string name;
    HleHandler fn;
    uint32_t thunk_va;
};
std::vector<HleEntry> g_hle_entries; // index 0 is unused (reserved for HLE_RETURN_SENTINEL)
std::atomic<CrashSymbolLookupFn> g_crash_lookup{nullptr};

Dynarmic::ExclusiveMonitor g_exclusive_monitor{GUEST_MAX_THREADS};
thread_local std::unique_ptr<GuestThread> tl_guest_thread;

// Global JIT cache invalidation ring buffer
struct InvalRange {
    uint32_t start;
    uint32_t len;
};
constexpr size_t INVAL_RING_SIZE = 256;
std::mutex g_inval_mtx;
std::array<InvalRange, INVAL_RING_SIZE> g_inval_ring{};
std::atomic<uint64_t> g_inval_epoch{0};

// Global thread registry & signal action table
std::mutex g_threads_mtx;
std::vector<GuestThread*> g_active_threads;

std::mutex g_sigact_mtx;
std::array<GuestSigAction, 65> g_guest_sigactions{};

void host_noop_signal_handler(int) {}

void ensure_host_noop_signals() {
    static std::once_flag once;
    std::call_once(once, []() {
        struct sigaction sa{};
        sa.sa_handler = host_noop_signal_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0; // no SA_RESTART so blocking syscalls return EINTR
        sigaction(SIGPWR, &sa, nullptr);
        sigaction(SIGXCPU, &sa, nullptr);
    });
}

class Cp15Coprocessor final : public Dynarmic::A32::Coprocessor {
public:
    explicit Cp15Coprocessor(uint32_t* tpidruro, uint32_t* tpidrurw)
        : tpidruro_(tpidruro), tpidrurw_(tpidrurw) {}

    static std::uint64_t cp15_barrier_cb(void*, std::uint32_t, std::uint32_t) {
        std::atomic_thread_fence(std::memory_order_seq_cst);
        return 0;
    }

    static std::uint64_t cp15_icimvau_cb(void*, std::uint32_t mva, std::uint32_t) {
        invalidate_jit_cache_range(mva & ~63u, 64);
        return 0;
    }

    static std::uint64_t cp15_pmccntr_cb(void*, std::uint32_t, std::uint32_t) {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<uint32_t>(
            static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec));
    }

    std::optional<Callback> CompileInternalOperation(
        bool, unsigned, Dynarmic::A32::CoprocReg, Dynarmic::A32::CoprocReg,
        Dynarmic::A32::CoprocReg, unsigned) override {
        return std::nullopt;
    }

    CallbackOrAccessOneWord CompileSendOneWord(
        bool two, unsigned opc1, Dynarmic::A32::CoprocReg CRn,
        Dynarmic::A32::CoprocReg CRm, unsigned opc2) override {
        if (!two && opc1 == 0 && CRn == Dynarmic::A32::CoprocReg::C13 &&
            CRm == Dynarmic::A32::CoprocReg::C0 && opc2 == 2) {
            return tpidrurw_;
        }
        if (!two && opc1 == 0 && CRn == Dynarmic::A32::CoprocReg::C7) {
            if (CRm == Dynarmic::A32::CoprocReg::C5 && opc2 == 1) {
                return Callback{cp15_icimvau_cb, std::nullopt};
            }
            return Callback{cp15_barrier_cb, std::nullopt};
        }
        static std::atomic<bool> logged{false};
        if (!logged.exchange(true)) {
            LOGW("Unhandled CP15 MCR opc1=%u CRn=c%d CRm=c%d opc2=%u (sinking)",
                 opc1, static_cast<int>(CRn), static_cast<int>(CRm), opc2);
        }
        return &dummy_sink_;
    }

    CallbackOrAccessTwoWords CompileSendTwoWords(
        bool, unsigned, Dynarmic::A32::CoprocReg) override {
        return std::monostate{};
    }

    CallbackOrAccessOneWord CompileGetOneWord(
        bool two, unsigned opc1, Dynarmic::A32::CoprocReg CRn,
        Dynarmic::A32::CoprocReg CRm, unsigned opc2) override {
        if (!two && opc1 == 0 && CRn == Dynarmic::A32::CoprocReg::C13 &&
            CRm == Dynarmic::A32::CoprocReg::C0) {
            if (opc2 == 3) return tpidruro_;
            if (opc2 == 2) return tpidrurw_;
        }
        if (!two && opc1 == 0 && CRn == Dynarmic::A32::CoprocReg::C0 &&
            CRm == Dynarmic::A32::CoprocReg::C0) {
            if (opc2 == 0) return &midr_val_;
            if (opc2 == 1) return &ctr_val_;
        }
        if (!two && opc1 == 0 && CRn == Dynarmic::A32::CoprocReg::C9 &&
            CRm == Dynarmic::A32::CoprocReg::C13 && opc2 == 0) {
            return Callback{cp15_pmccntr_cb, std::nullopt};
        }
        return &dummy_zero_;
    }

    CallbackOrAccessTwoWords CompileGetTwoWords(
        bool, unsigned, Dynarmic::A32::CoprocReg) override {
        return std::monostate{};
    }

    std::optional<Callback> CompileLoadWords(
        bool, bool, Dynarmic::A32::CoprocReg, std::optional<std::uint8_t>) override {
        return std::nullopt;
    }

    std::optional<Callback> CompileStoreWords(
        bool, bool, Dynarmic::A32::CoprocReg, std::optional<std::uint8_t>) override {
        return std::nullopt;
    }

private:
    uint32_t* tpidruro_;
    uint32_t* tpidrurw_;
    uint32_t dummy_sink_ = 0;
    uint32_t dummy_zero_ = 0;
    uint32_t midr_val_ = 0x413FC090u;
    uint32_t ctr_val_ = 0x83338003u;
};

} // namespace

Dynarmic::ExclusiveMonitor& get_global_monitor() {
    return g_exclusive_monitor;
}

void set_crash_symbol_lookup(CrashSymbolLookupFn fn) {
    g_crash_lookup.store(fn, std::memory_order_release);
}

void invalidate_jit_cache_range(uint32_t start, uint32_t len) {
    {
        std::lock_guard<std::mutex> lock(g_inval_mtx);
        uint64_t idx = g_inval_epoch.load(std::memory_order_relaxed);
        g_inval_ring[idx % INVAL_RING_SIZE] = {start, len};
        g_inval_epoch.store(idx + 1, std::memory_order_release);
    }
    if (GuestThread* gt = GuestThread::current()) {
        gt->sync_jit_cache();
    }
}

void set_guest_sigaction(int sig, const GuestSigAction& act, GuestSigAction* old_out) {
    if (sig <= 0 || sig >= 65) return;
    std::lock_guard<std::mutex> lock(g_sigact_mtx);
    if (old_out) *old_out = g_guest_sigactions[sig];
    g_guest_sigactions[sig] = act;
}

void get_guest_sigaction(int sig, GuestSigAction* out) {
    if (!out) return;
    if (sig <= 0 || sig >= 65) { *out = {}; return; }
    std::lock_guard<std::mutex> lock(g_sigact_mtx);
    *out = g_guest_sigactions[sig];
}

GuestThread* find_guest_thread_by_tid(uint32_t guest_tid) {
    std::lock_guard<std::mutex> lock(g_threads_mtx);
    for (GuestThread* t : g_active_threads) {
        if (t && t->guest_tid() == guest_tid) return t;
    }
    return nullptr;
}

uint32_t register_hle_function(const char* name, HleHandler fn) {
    std::lock_guard<std::mutex> lock(g_hle_mutex);
    if (g_hle_entries.empty()) {
        g_hle_entries.push_back({"__return_sentinel__", nullptr, HLE_RETURN_SENTINEL});
    }
    for (size_t i = 1; i < g_hle_entries.size(); ++i) {
        if (g_hle_entries[i].name == name) {
            g_hle_entries[i].fn = fn;
            return g_hle_entries[i].thunk_va;
        }
    }
    uint32_t idx = static_cast<uint32_t>(g_hle_entries.size());
    uint32_t thunk = guest_register_svc_slot(idx);
    g_hle_entries.push_back({name, fn, thunk});
    return thunk;
}

uint32_t find_hle_thunk(const char* name) {
    std::lock_guard<std::mutex> lock(g_hle_mutex);
    for (size_t i = 1; i < g_hle_entries.size(); ++i) {
        if (g_hle_entries[i].name == name) {
            return g_hle_entries[i].thunk_va;
        }
    }
    return 0;
}

struct GuestThread::Impl final : public Dynarmic::A32::UserCallbacks {
    GuestThread& owner;
    uint32_t tpidruro = 0;
    uint32_t tpidrurw = 0;
    std::shared_ptr<Cp15Coprocessor> cp15;
    std::vector<std::unique_ptr<Dynarmic::A32::Jit>> jits;
    int active_depth = -1;
    Dynarmic::A32::Jit* active_jit = nullptr;
    std::mutex jit_mtx;

    explicit Impl(GuestThread& t) : owner(t) {
        tpidruro = t.slot_ ? t.slot_->tls_base : 0;
        cp15 = std::make_shared<Cp15Coprocessor>(&tpidruro, &tpidrurw);
    }

    Dynarmic::A32::Jit* get_or_create_jit(int depth) {
        while (static_cast<int>(jits.size()) <= depth) {
            Dynarmic::A32::UserConfig cfg;
            cfg.callbacks = this;
            cfg.processor_id = owner.slot_ ? static_cast<size_t>(owner.slot_->slot_id) : 0;
            cfg.global_monitor = &g_exclusive_monitor;
            cfg.arch_version = Dynarmic::A32::ArchVersion::v8;
            cfg.coprocessors[15] = cp15;
            cfg.fastmem_pointer = reinterpret_cast<std::uintptr_t>(g_guest_base);
            cfg.fastmem_exclusive_access = true;
            cfg.define_unpredictable_behaviour = true;
            cfg.enable_cycle_counting = false;
            cfg.always_little_endian = true;
            cfg.code_cache_size = (jits.empty()) ? (16 * 1024 * 1024) : (8 * 1024 * 1024);
            jits.push_back(std::make_unique<Dynarmic::A32::Jit>(cfg));
        }
        return jits[depth].get();
    }

    static bool valid_addr(uint32_t vaddr) {
        return vaddr >= GUEST_HLE_THUNK_BASE;
    }

    std::uint8_t MemoryRead8(Dynarmic::A32::VAddr vaddr) override {
        if (!valid_addr(vaddr)) {
            owner.DumpCrash("NULL_READ8", active_jit ? active_jit->Regs()[15] : 0);
            if (active_jit) active_jit->HaltExecution();
            return 0;
        }
        return g_guest_base[vaddr];
    }

    std::uint16_t MemoryRead16(Dynarmic::A32::VAddr vaddr) override {
        if (!valid_addr(vaddr)) {
            owner.DumpCrash("NULL_READ16", active_jit ? active_jit->Regs()[15] : 0);
            if (active_jit) active_jit->HaltExecution();
            return 0;
        }
        uint16_t val;
        std::memcpy(&val, g_guest_base + vaddr, 2);
        return val;
    }

    std::uint32_t MemoryRead32(Dynarmic::A32::VAddr vaddr) override {
        if (!valid_addr(vaddr)) {
            owner.DumpCrash("NULL_READ32", active_jit ? active_jit->Regs()[15] : 0);
            if (active_jit) active_jit->HaltExecution();
            return 0;
        }
        uint32_t val;
        std::memcpy(&val, g_guest_base + vaddr, 4);
        return val;
    }

    std::uint64_t MemoryRead64(Dynarmic::A32::VAddr vaddr) override {
        if (!valid_addr(vaddr)) {
            owner.DumpCrash("NULL_READ64", active_jit ? active_jit->Regs()[15] : 0);
            if (active_jit) active_jit->HaltExecution();
            return 0;
        }
        uint64_t val;
        std::memcpy(&val, g_guest_base + vaddr, 8);
        return val;
    }

    void MemoryWrite8(Dynarmic::A32::VAddr vaddr, std::uint8_t value) override {
        if (!valid_addr(vaddr)) {
            owner.DumpCrash("NULL_WRITE8", active_jit ? active_jit->Regs()[15] : 0);
            if (active_jit) active_jit->HaltExecution();
            return;
        }
        g_guest_base[vaddr] = value;
    }

    void MemoryWrite16(Dynarmic::A32::VAddr vaddr, std::uint16_t value) override {
        if (!valid_addr(vaddr)) {
            owner.DumpCrash("NULL_WRITE16", active_jit ? active_jit->Regs()[15] : 0);
            if (active_jit) active_jit->HaltExecution();
            return;
        }
        std::memcpy(g_guest_base + vaddr, &value, 2);
    }

    void MemoryWrite32(Dynarmic::A32::VAddr vaddr, std::uint32_t value) override {
        if (!valid_addr(vaddr)) {
            owner.DumpCrash("NULL_WRITE32", active_jit ? active_jit->Regs()[15] : 0);
            if (active_jit) active_jit->HaltExecution();
            return;
        }
        std::memcpy(g_guest_base + vaddr, &value, 4);
    }

    void MemoryWrite64(Dynarmic::A32::VAddr vaddr, std::uint64_t value) override {
        if (!valid_addr(vaddr)) {
            owner.DumpCrash("NULL_WRITE64", active_jit ? active_jit->Regs()[15] : 0);
            if (active_jit) active_jit->HaltExecution();
            return;
        }
        std::memcpy(g_guest_base + vaddr, &value, 8);
    }

    bool MemoryWriteExclusive8(Dynarmic::A32::VAddr vaddr, std::uint8_t value, std::uint8_t expected) override {
        if (!valid_addr(vaddr)) return false;
        return __atomic_compare_exchange_n(g_guest_base + vaddr, &expected, value, false,
                                           __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    }

    bool MemoryWriteExclusive16(Dynarmic::A32::VAddr vaddr, std::uint16_t value, std::uint16_t expected) override {
        if (!valid_addr(vaddr)) return false;
        return __atomic_compare_exchange_n(reinterpret_cast<uint16_t*>(g_guest_base + vaddr),
                                           &expected, value, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    }

    bool MemoryWriteExclusive32(Dynarmic::A32::VAddr vaddr, std::uint32_t value, std::uint32_t expected) override {
        if (!valid_addr(vaddr)) return false;
        return __atomic_compare_exchange_n(reinterpret_cast<uint32_t*>(g_guest_base + vaddr),
                                           &expected, value, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    }

    bool MemoryWriteExclusive64(Dynarmic::A32::VAddr vaddr, std::uint64_t value, std::uint64_t expected) override {
        if (!valid_addr(vaddr)) return false;
        return __atomic_compare_exchange_n(reinterpret_cast<uint64_t*>(g_guest_base + vaddr),
                                           &expected, value, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    }

    void InterpreterFallback(Dynarmic::A32::VAddr pc, size_t num_instructions) override {
        LOGE("InterpreterFallback at PC=0x%08x (n=%zu)", pc, num_instructions);
        owner.DumpCrash("INTERPRETER_FALLBACK", pc);
        if (active_jit) active_jit->HaltExecution();
    }

    void CallSVC(std::uint32_t swi) override {
        if (swi == 0) {
            if (!active_jit) return;
            uint32_t pc = active_jit->Regs()[15];
            if (pc == HLE_RETURN_SENTINEL || pc == HLE_RETURN_SENTINEL + 4) {
                active_jit->HaltExecution();
                return;
            }
            // Raw ARM32 Linux EABI syscall (svc #0 with syscall number in r7)
            uint32_t nr = active_jit->Regs()[7];
            if (nr == 0xF0002u /* __ARM_NR_cacheflush */) {
                uint32_t s = active_jit->Regs()[0];
                uint32_t e = active_jit->Regs()[1];
                if (e > s) {
                    invalidate_jit_cache_range(s, e - s);
                }
                active_jit->Regs()[0] = 0;
            } else if (nr == 224u /* __NR_gettid */) {
                active_jit->Regs()[0] = static_cast<uint32_t>(gettid());
            } else if (nr == 20u /* __NR_getpid */) {
                active_jit->Regs()[0] = static_cast<uint32_t>(getpid());
            } else if (nr == 175u /* __NR_rt_sigprocmask */) {
                active_jit->Regs()[0] = 0;
            } else {
                active_jit->Regs()[0] = static_cast<uint32_t>(-ENOSYS);
            }
            return;
        }
        HleHandler fn = nullptr;
        if (swi < g_hle_entries.size()) {
            fn = g_hle_entries[swi].fn;
        }
        if (!fn) {
            LOGE("Unhandled SVC #%u at PC=0x%08x LR=0x%08x",
                 swi, active_jit ? active_jit->Regs()[15] : 0, active_jit ? active_jit->Regs()[14] : 0);
            if (active_jit) active_jit->HaltExecution();
            return;
        }
        owner.pc_overridden_ = false;
        fn(owner);
        owner.sync_jit_cache();
        if (!owner.pc_overridden_ && active_jit) {
            uint32_t lr = active_jit->Regs()[14];
            uint32_t cpsr = active_jit->Cpsr();
            if (lr & 1u) {
                cpsr |= (1u << 5);
            } else {
                cpsr &= ~(1u << 5);
            }
            active_jit->SetCpsr(cpsr);
            active_jit->Regs()[15] = lr & ~1u;
        }
    }

    void ExceptionRaised(Dynarmic::A32::VAddr pc, Dynarmic::A32::Exception exception) override {
        LOGE("ARM32 Exception (%d) at PC=0x%08x", static_cast<int>(exception), pc);
        owner.DumpCrash("EXCEPTION", pc);
        if (active_jit) active_jit->HaltExecution();
    }

    void AddTicks(std::uint64_t) override {}
    std::uint64_t GetTicksRemaining() override { return 1000000; }
};

GuestThread::GuestThread() {
    slot_ = alloc_thread_slot();
    os_tid_ = gettid();
    host_pthread_ = pthread_self();
    impl_ = std::make_unique<Impl>(*this);
    last_inval_epoch_ = g_inval_epoch.load(std::memory_order_acquire);
    std::lock_guard<std::mutex> lock(g_threads_mtx);
    g_active_threads.push_back(this);
}

GuestThread::~GuestThread() {
    {
        std::lock_guard<std::mutex> lock(g_threads_mtx);
        g_active_threads.erase(
            std::remove(g_active_threads.begin(), g_active_threads.end(), this),
            g_active_threads.end());
    }
    impl_.reset();
    if (slot_) {
        free_thread_slot(slot_);
        slot_ = nullptr;
    }
}

GuestThread* GuestThread::current() {
    return tl_guest_thread.get();
}

GuestThread* GuestThread::ensure_current() {
    if (!tl_guest_thread) {
        tl_guest_thread = std::make_unique<GuestThread>();
    }
    return tl_guest_thread.get();
}

void GuestThread::sync_jit_cache() {
    uint64_t cur_epoch = g_inval_epoch.load(std::memory_order_acquire);
    if (cur_epoch == last_inval_epoch_ || !impl_) return;

    std::vector<InvalRange> ranges;
    bool full_clear = false;
    {
        std::lock_guard<std::mutex> lock(g_inval_mtx);
        cur_epoch = g_inval_epoch.load(std::memory_order_relaxed);
        uint64_t delta = cur_epoch - last_inval_epoch_;
        if (delta == 0) return;
        if (delta > INVAL_RING_SIZE) {
            full_clear = true;
        } else {
            for (uint64_t i = last_inval_epoch_; i < cur_epoch; ++i) {
                const InvalRange& r = g_inval_ring[i % INVAL_RING_SIZE];
                if (r.len == 0 || r.len >= 0x10000000u) {
                    full_clear = true;
                    break;
                }
                ranges.push_back(r);
            }
        }
        last_inval_epoch_ = cur_epoch;
    }

    for (auto& j : impl_->jits) {
        if (!j) continue;
        if (full_clear) {
            j->ClearCache();
        } else {
            for (const auto& r : ranges) {
                j->InvalidateCacheRange(r.start, r.len);
            }
        }
    }
}

bool GuestThread::has_pending_unmasked_signals() const {
    uint64_t pend = pending_signals_.load(std::memory_order_acquire);
    if (pend == 0) return false;
    for (int sig = 1; sig <= 64; ++sig) {
        if ((pend & (1ULL << sig)) == 0) continue;
        if (sig <= 32 && (sig_mask_ & (1u << (sig - 1))) != 0) continue;
        return true;
    }
    return false;
}

void GuestThread::deliver_pending_signals(uint32_t mask_override, bool use_override) {
    if (signal_depth_ >= 8) return;
    uint64_t pend = pending_signals_.load(std::memory_order_acquire);
    if (pend == 0) return;

    uint32_t eff_mask = use_override ? mask_override : sig_mask_;
    ++signal_depth_;

    for (int sig = 1; sig <= 64; ++sig) {
        uint64_t bit = 1ULL << sig;
        if ((pend & bit) == 0) continue;
        if (sig <= 32 && (eff_mask & (1u << (sig - 1))) != 0) continue;

        uint64_t prev = pending_signals_.fetch_and(~bit, std::memory_order_acq_rel);
        if ((prev & bit) == 0) continue;

        GuestSigAction act;
        get_guest_sigaction(sig, &act);
        if (act.handler_va <= 1) continue; // SIG_DFL or SIG_IGN

        // Build ARM32 siginfo_t (128B) + ucontext_t (724B) on guest stack
        uint32_t cur_sp = impl_->active_jit ? impl_->active_jit->Regs()[13] : stack_top();
        uint32_t uc_va = (cur_sp - 864u) & ~7u;
        uint32_t si_va = uc_va + 728u;
        if (uc_va >= GUEST_THREAD_BASE) {
            std::memset(g_guest_base + uc_va, 0, 864);
            guest_write<int32_t>(si_va + 0, sig); // si_signo
            if (impl_->active_jit) {
                const auto& r = impl_->active_jit->Regs();
                for (int i = 0; i < 16; ++i) {
                    guest_write<uint32_t>(uc_va + 20 + 12 + i * 4, r[i]);
                }
                guest_write<uint32_t>(uc_va + 20 + 76, impl_->active_jit->Cpsr());
            }
            guest_write<uint32_t>(uc_va + 104, eff_mask);
        }

        uint32_t saved_mask = sig_mask_;
        sig_mask_ |= act.mask;
        if (sig <= 32 && !(act.flags & 0x40000000u /* SA_NODEFER */)) {
            sig_mask_ |= (1u << (sig - 1));
        }

        uint32_t saved_sp = 0;
        bool pushed_frame = (impl_->active_jit != nullptr && uc_va >= GUEST_THREAD_BASE);
        if (pushed_frame) {
            saved_sp = impl_->active_jit->Regs()[13];
            impl_->active_jit->Regs()[13] = uc_va;
        }
        uint32_t regs[4] = {static_cast<uint32_t>(sig), si_va, uc_va, 0};
        CallGuest(act.handler_va, regs);
        if (pushed_frame && impl_->active_jit) {
            impl_->active_jit->Regs()[13] = saved_sp;
        }
        sig_mask_ = saved_mask;
    }

    --signal_depth_;
}

int GuestThread::sigsuspend_wait(uint32_t temp_mask) {
    {
        std::unique_lock<std::mutex> lock(sig_mtx_);
        sig_cv_.wait(lock, [&]() {
            uint64_t pend = pending_signals_.load(std::memory_order_acquire);
            for (int sig = 1; sig <= 64; ++sig) {
                if ((pend & (1ULL << sig)) == 0) continue;
                if (sig <= 32 && (temp_mask & (1u << (sig - 1))) != 0) continue;
                return true;
            }
            return false;
        });
    }
    deliver_pending_signals(temp_mask, true);
    guest_errno_ = EINTR;
    return -1;
}

uint32_t GuestThread::swap_sig_mask(int how, uint32_t new_set, bool has_new) {
    uint32_t old = sig_mask_;
    if (has_new) {
        if (how == 0 /* SIG_BLOCK */) sig_mask_ |= new_set;
        else if (how == 1 /* SIG_UNBLOCK */) sig_mask_ &= ~new_set;
        else if (how == 2 /* SIG_SETMASK */) sig_mask_ = new_set;
    }
    return old;
}

int send_guest_signal_impl(GuestThread* target, int sig) {
    if (!target) return ESRCH;
    if (sig == 0) return 0;
    if (sig < 0 || sig >= 65) return EINVAL;

    ensure_host_noop_signals();
    {
        std::lock_guard<std::mutex> lk(target->sig_mtx_);
        target->pending_signals_.fetch_or(1ULL << sig, std::memory_order_release);
    }
    target->sig_cv_.notify_all();

    {
        std::lock_guard<std::mutex> jlk(target->impl_->jit_mtx);
        if (target->impl_->active_jit) {
            target->impl_->active_jit->HaltExecution(Dynarmic::HaltReason::UserDefined2);
        }
    }

    if (sig == SIGPWR || sig == SIGXCPU) {
        pthread_kill(target->host_pthread_, sig);
    }
    return 0;
}

int send_guest_signal_by_tid(uint32_t guest_tid, int sig) {
    GuestThread* target = find_guest_thread_by_tid(guest_tid);
    return send_guest_signal_impl(target, sig);
}

int send_guest_signal_by_os_tid(int os_tid, int sig) {
    GuestThread* target = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_threads_mtx);
        for (GuestThread* t : g_active_threads) {
            if (t && t->os_tid() == os_tid) {
                target = t;
                break;
            }
        }
    }
    return send_guest_signal_impl(target, sig);
}

uint64_t GuestThread::CallGuest(uint32_t pc, const uint32_t* regs_r0_r3,
                                const uint32_t* stack_args, size_t stack_count) {
    sync_jit_cache();

    int prev_depth = impl_->active_depth;
    Dynarmic::A32::Jit* prev_jit = impl_->active_jit;

    int depth = prev_depth + 1;
    Dynarmic::A32::Jit* jit = impl_->get_or_create_jit(depth);

    // Determine initial SP: if nested, continue below previous SP; otherwise use slot stack_top
    uint32_t sp = (prev_jit != nullptr)
        ? prev_jit->Regs()[13]
        : (slot_ ? slot_->stack_top : 0);

    // Maintain 8-byte AAPCS stack alignment
    if (stack_count > 0) {
        uint32_t bytes = static_cast<uint32_t>(stack_count * 4);
        sp = (sp - bytes) & ~7u;
        std::memcpy(g_guest_base + sp, stack_args, bytes);
    } else {
        sp &= ~7u;
    }

    jit->Regs().fill(0);
    jit->ExtRegs().fill(0);
    if (regs_r0_r3) {
        for (int i = 0; i < 4; ++i) {
            jit->Regs()[i] = regs_r0_r3[i];
        }
    }
    jit->Regs()[13] = sp;
    jit->Regs()[14] = HLE_RETURN_SENTINEL;
    jit->Regs()[15] = pc & ~1u;
    jit->SetCpsr(0x00000010u | ((pc & 1u) ? (1u << 5) : 0u));
    jit->SetFpscr(0);

    {
        std::lock_guard<std::mutex> jlk(impl_->jit_mtx);
        impl_->active_depth = depth;
        impl_->active_jit = jit;
    }

    while (true) {
        Dynarmic::HaltReason hr = jit->Run();
        bool cont = false;
        if (Dynarmic::Has(hr, Dynarmic::HaltReason::UserDefined2)) {
            jit->ClearHalt(Dynarmic::HaltReason::UserDefined2);
            deliver_pending_signals(0, false);
            hr &= ~Dynarmic::HaltReason::UserDefined2;
            cont = true;
        }
        if (Dynarmic::Has(hr, Dynarmic::HaltReason::CacheInvalidation)) {
            hr &= ~Dynarmic::HaltReason::CacheInvalidation;
            cont = true;
        }
        if (cont && !hr) {
            continue;
        }
        break;
    }

    uint64_t ret = static_cast<uint64_t>(jit->Regs()[0]) |
                   (static_cast<uint64_t>(jit->Regs()[1]) << 32);

    {
        std::lock_guard<std::mutex> jlk(impl_->jit_mtx);
        impl_->active_depth = prev_depth;
        impl_->active_jit = prev_jit;
    }
    return ret;
}

uint32_t GuestThread::get_reg(int idx) const {
    return impl_->active_jit ? impl_->active_jit->Regs()[idx] : 0;
}

void GuestThread::set_reg(int idx, uint32_t val) {
    if (impl_->active_jit) impl_->active_jit->Regs()[idx] = val;
}

void GuestThread::set_pc(uint32_t v) {
    if (!impl_->active_jit) return;
    uint32_t cpsr = impl_->active_jit->Cpsr();
    if (v & 1u) cpsr |= (1u << 5);
    else cpsr &= ~(1u << 5);
    impl_->active_jit->SetCpsr(cpsr);
    impl_->active_jit->Regs()[15] = v & ~1u;
}

uint32_t GuestThread::get_cpsr() const {
    return impl_->active_jit ? impl_->active_jit->Cpsr() : 0;
}

void GuestThread::set_cpsr(uint32_t v) {
    if (impl_->active_jit) impl_->active_jit->SetCpsr(v);
}

uint32_t GuestThread::get_s_reg(int idx) const {
    return impl_->active_jit ? impl_->active_jit->ExtRegs()[idx] : 0;
}

void GuestThread::set_s_reg(int idx, uint32_t val) {
    if (impl_->active_jit) impl_->active_jit->ExtRegs()[idx] = val;
}

uint64_t GuestThread::get_d_reg(int idx) const {
    if (!impl_->active_jit) return 0;
    uint64_t lo = impl_->active_jit->ExtRegs()[idx * 2];
    uint64_t hi = impl_->active_jit->ExtRegs()[idx * 2 + 1];
    return lo | (hi << 32);
}

void GuestThread::set_d_reg(int idx, uint64_t val) {
    if (!impl_->active_jit) return;
    impl_->active_jit->ExtRegs()[idx * 2] = static_cast<uint32_t>(val);
    impl_->active_jit->ExtRegs()[idx * 2 + 1] = static_cast<uint32_t>(val >> 32);
}

void GuestThread::Halt() {
    if (impl_->active_jit) impl_->active_jit->HaltExecution();
}

void GuestThread::DumpCrash(const char* reason, uint32_t pc) {
    auto lookup = g_crash_lookup.load(std::memory_order_acquire);
    std::string pc_desc = lookup ? lookup(pc) : "";
    uint32_t lr = get_reg(14);
    std::string lr_desc = lookup ? lookup(lr) : "";
    LOGE("=== CRASH [%s] slot=%d ===", reason, slot_id());
    LOGE("PC=0x%08x (%s) LR=0x%08x (%s) SP=0x%08x CPSR=0x%08x",
         pc, pc_desc.c_str(), lr, lr_desc.c_str(), get_reg(13), get_cpsr());
    LOGE("R0=0x%08x R1=0x%08x R2=0x%08x R3=0x%08x R4=0x%08x R5=0x%08x",
         get_reg(0), get_reg(1), get_reg(2), get_reg(3), get_reg(4), get_reg(5));
    LOGE("R6=0x%08x R7=0x%08x R8=0x%08x R9=0x%08x R10=0x%08x R11=0x%08x R12=0x%08x",
         get_reg(6), get_reg(7), get_reg(8), get_reg(9), get_reg(10), get_reg(11), get_reg(12));
    uint32_t sp = get_reg(13);
    if (sp >= GUEST_THREAD_BASE && sp < 0xFF000000u && lookup) {
        LOGE("--- Guest stack return candidates ---");
        for (uint32_t off = 0; off < 0x400; off += 4) {
            uint32_t w = guest_read<uint32_t>(sp + off);
            if (w >= GUEST_ELF_BASE && w < GUEST_ELF_END) {
                std::string d = lookup(w);
                if (!d.empty()) LOGE("  [sp+0x%03x] 0x%08x %s", off, w, d.c_str());
            }
        }
    }
}

} // namespace tinydroid32
