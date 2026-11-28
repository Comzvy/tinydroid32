#include "guest_mem.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <sys/mman.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>

namespace tinydroid32 {

uint8_t* g_guest_base = nullptr;

namespace {

std::mutex g_mem_mutex;
bool g_initialized = false;

uint32_t g_elf_cursor = GUEST_ELF_BASE;
uint32_t g_hle_data_cursor = GUEST_HLE_DATA_BASE;
std::unordered_map<std::string, uint32_t> g_intern_cache;

// 100% out-of-band host-metadata guest heap allocator (zero metadata in guest RAM)
uint32_t g_heap_top = GUEST_HEAP_BASE;
uint32_t g_heap_committed_end = GUEST_HEAP_BASE;
std::unordered_map<uint32_t, uint32_t> g_alloc_sizes; // payload_va -> reserved_block_size
std::map<uint32_t, uint32_t> g_free_by_addr;          // addr -> size
std::set<std::pair<uint32_t, uint32_t>> g_free_by_size; // {size, addr}

inline uint32_t align_up(uint32_t v, uint32_t a) {
    return (v + a - 1) & ~(a - 1);
}

void free_erase(uint32_t addr, uint32_t sz) {
    g_free_by_addr.erase(addr);
    g_free_by_size.erase({sz, addr});
}

void free_insert_coalesce(uint32_t addr, uint32_t sz) {
    if (sz == 0) return;

    auto next = g_free_by_addr.lower_bound(addr);
    if (next != g_free_by_addr.begin()) {
        auto prev = std::prev(next);
        if (prev->first + prev->second == addr) {
            uint32_t p_addr = prev->first;
            uint32_t p_sz = prev->second;
            free_erase(p_addr, p_sz);
            addr = p_addr;
            sz += p_sz;
        }
    }

    next = g_free_by_addr.lower_bound(addr);
    if (next != g_free_by_addr.end() && addr + sz == next->first) {
        uint32_t n_addr = next->first;
        uint32_t n_sz = next->second;
        free_erase(n_addr, n_sz);
        sz += n_sz;
    }

    g_free_by_addr[addr] = sz;
    g_free_by_size.insert({sz, addr});
}

bool ensure_heap_committed(uint32_t target_end) {
    if (target_end <= g_heap_committed_end) return true;
    uint32_t new_end = align_up(target_end, 1024 * 1024); // commit in 1 MB chunks
    if (new_end > GUEST_HEAP_END) new_end = GUEST_HEAP_END;
    if (target_end > new_end) return false;
    uint32_t len = new_end - g_heap_committed_end;
    void* p = mmap(g_guest_base + g_heap_committed_end, len, PROT_READ | PROT_WRITE,
                   MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return false;
    g_heap_committed_end = new_end;
    return true;
}

uint32_t guest_alloc_hle_data_locked(uint32_t size, uint32_t align) {
    uint32_t addr = align_up(g_hle_data_cursor, std::max(align, 4u));
    uint32_t end = addr + size;
    if (end > GUEST_HLE_DATA_BASE + GUEST_HLE_DATA_SIZE) return 0;
    g_hle_data_cursor = end;
    std::memset(g_guest_base + addr, 0, size);
    return addr;
}

// Guest mmap bitmap/region tracker (64 KB granularity in 0xC0000000..0xDF000000)
constexpr uint32_t MMAP_PAGE_UNIT = 4096;
struct MmapRange {
    uint32_t start;
    uint32_t size;
};
std::vector<MmapRange> g_mmap_ranges;

ThreadSlot g_thread_slots[GUEST_MAX_THREADS] = {};

} // namespace

bool init_guest_memory() {
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    if (g_initialized) return true;

    void* base = mmap(nullptr, 1ULL << 32, PROT_NONE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (base == MAP_FAILED) {
        return false;
    }
    g_guest_base = static_cast<uint8_t*>(base);

    // Map HLE thunk table (RWX so Dynarmic can read SVC instructions)
    if (!guest_map_fixed(GUEST_HLE_THUNK_BASE, GUEST_HLE_THUNK_SIZE,
                         PROT_READ | PROT_WRITE | PROT_EXEC)) {
        return false;
    }
    // Map HLE static data pool
    if (!guest_map_fixed(GUEST_HLE_DATA_BASE, GUEST_HLE_DATA_SIZE,
                         PROT_READ | PROT_WRITE)) {
        return false;
    }

    // Reserve slot 0 as HLE_RETURN_SENTINEL: SVC #0 (0xEF000000)
    guest_register_svc_slot(0);

    // Map Linux ARM32 kuser helpers page (0xFFFF0000..0xFFFF1000)
    if (guest_map_fixed(0xFFFF0000u, 4096, PROT_READ | PROT_WRITE | PROT_EXEC)) {
        // 0xFFFF0FA0: __kuser_memory_barrier: dmb sy; bx lr
        const uint32_t kuser_dmb[2] = {0xF57FF05Fu, 0xE12FFF1Eu};
        std::memcpy(g_guest_base + 0xFFFF0FA0u, kuser_dmb, sizeof(kuser_dmb));

        // 0xFFFF0FC0: __kuser_cmpxchg(oldval, newval, ptr)
        const uint32_t kuser_cmpxchg[7] = {
            0xE1923F9Fu, // ldrex r3, [r2]
            0xE0533000u, // subs r3, r3, r0
            0x01823F91u, // strexeq r3, r1, [r2]
            0x03330001u, // teqeq r3, #1
            0x0AFFFFFAu, // beq 0xFFFF0FC0
            0xE2730000u, // rsbs r0, r3, #0 (r0=0 & C=1 on success; r0!=0 & C=0 on fail)
            0xE12FFF1Eu, // bx lr
        };
        std::memcpy(g_guest_base + 0xFFFF0FC0u, kuser_cmpxchg, sizeof(kuser_cmpxchg));

        // 0xFFFF0FE0: __kuser_get_tls: mrc p15, 0, r0, c13, c0, 3; bx lr
        const uint32_t kuser_tls[2] = {0xEE1D0F70u, 0xE12FFF1Eu};
        std::memcpy(g_guest_base + 0xFFFF0FE0u, kuser_tls, sizeof(kuser_tls));
    }

    // Initialize thread slots metadata
    for (uint32_t i = 0; i < GUEST_MAX_THREADS; ++i) {
        g_thread_slots[i].slot_id = static_cast<int>(i);
        uint32_t base_addr = GUEST_THREAD_BASE + i * GUEST_THREAD_SLOT_SZ;
        g_thread_slots[i].stack_base = base_addr;
        g_thread_slots[i].stack_top = base_addr + 0x00200000u - 16; // 2 MB stack
        g_thread_slots[i].tls_base = base_addr + 0x00200000u;       // 64 KB TLS
        g_thread_slots[i].in_use = false;
    }

    g_initialized = true;
    return true;
}

void shutdown_guest_memory() {
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    if (!g_initialized) return;
    g_intern_cache.clear();
    g_alloc_sizes.clear();
    g_free_by_addr.clear();
    g_free_by_size.clear();
    g_heap_top = GUEST_HEAP_BASE;
    g_heap_committed_end = GUEST_HEAP_BASE;
    g_elf_cursor = GUEST_ELF_BASE;
    g_hle_data_cursor = GUEST_HLE_DATA_BASE;
    if (g_guest_base) {
        munmap(g_guest_base, 1ULL << 32);
        g_guest_base = nullptr;
    }
    g_initialized = false;
}

bool guest_map_fixed(uint32_t addr, uint32_t size, int prot) {
    uint32_t aligned_start = addr & ~4095u;
    uint32_t aligned_end = align_up(addr + size, 4096);
    void* p = mmap(g_guest_base + aligned_start, aligned_end - aligned_start, prot,
                   MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p != MAP_FAILED;
}

bool guest_protect(uint32_t addr, uint32_t size, int prot) {
    uint32_t aligned_start = addr & ~4095u;
    uint32_t aligned_end = align_up(addr + size, 4096);
    return mprotect(g_guest_base + aligned_start, aligned_end - aligned_start, prot) == 0;
}

uint32_t guest_alloc_elf_space(uint32_t size, uint32_t align) {
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    uint32_t addr = align_up(g_elf_cursor, std::max(align, 4096u));
    uint32_t end = align_up(addr + size, 4096);
    if (end > GUEST_ELF_END) return 0;
    g_elf_cursor = end;
    return addr;
}

uint32_t guest_alloc_hle_data(uint32_t size, uint32_t align) {
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    return guest_alloc_hle_data_locked(size, align);
}

uint32_t guest_intern_string(const char* str) {
    if (!str) return 0;
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    auto it = g_intern_cache.find(str);
    if (it != g_intern_cache.end()) {
        return it->second;
    }
    size_t len = std::strlen(str) + 1;
    uint32_t addr = guest_alloc_hle_data_locked(static_cast<uint32_t>(len), 1);
    if (addr) {
        std::memcpy(g_guest_base + addr, str, len);
        g_intern_cache.emplace(str, addr);
    }
    return addr;
}

uint32_t guest_register_svc_slot(uint32_t idx) {
    uint32_t addr = GUEST_HLE_THUNK_BASE + idx * 4;
    if (addr + 4 > GUEST_HLE_THUNK_BASE + GUEST_HLE_THUNK_SIZE) return 0;
    uint32_t insn = 0xEF000000u | (idx & 0x00FFFFFFu);
    std::memcpy(g_guest_base + addr, &insn, 4);
    return addr;
}

static uint32_t guest_malloc_aligned_locked(uint32_t align, uint32_t size) {
    if (size > 0x70000000u) return 0;
    if (align < 16u || (align & (align - 1u)) != 0) align = 16u;
    uint32_t req = align_up(std::max<uint32_t>(size, 16u) + 16u, 16u);

    auto it = g_free_by_size.lower_bound({req, 0});
    if (align == 16u) {
        if (it != g_free_by_size.end()) {
            uint32_t blk_sz = it->first;
            uint32_t blk_addr = it->second;
            free_erase(blk_addr, blk_sz);
            if (blk_sz > req) {
                free_insert_coalesce(blk_addr + req, blk_sz - req);
            }
            g_alloc_sizes[blk_addr] = req;
            return blk_addr;
        }
    } else {
        int checked = 0;
        for (; it != g_free_by_size.end() && checked < 64; ++it, ++checked) {
            uint32_t blk_sz = it->first;
            uint32_t blk_addr = it->second;
            uint32_t aligned = align_up(blk_addr, align);
            if (aligned >= blk_addr && aligned <= blk_addr + blk_sz && req <= (blk_addr + blk_sz) - aligned) {
                free_erase(blk_addr, blk_sz);
                if (aligned > blk_addr) {
                    free_insert_coalesce(blk_addr, aligned - blk_addr);
                }
                uint32_t suffix_start = aligned + req;
                uint32_t blk_end = blk_addr + blk_sz;
                if (suffix_start < blk_end) {
                    free_insert_coalesce(suffix_start, blk_end - suffix_start);
                }
                g_alloc_sizes[aligned] = req;
                return aligned;
            }
        }
    }

    // Carve from heap top
    uint32_t aligned = align_up(g_heap_top, align);
    if (aligned < g_heap_top || aligned > GUEST_HEAP_END || req > GUEST_HEAP_END - aligned) {
        return 0;
    }
    if (!ensure_heap_committed(aligned + req)) return 0;

    if (aligned > g_heap_top) {
        free_insert_coalesce(g_heap_top, aligned - g_heap_top);
    }
    g_heap_top = aligned + req;
    g_alloc_sizes[aligned] = req;
    return aligned;
}

static uint32_t guest_malloc_locked(uint32_t size) {
    return guest_malloc_aligned_locked(16u, size);
}

static void guest_free_locked(uint32_t ptr) {
    auto it = g_alloc_sizes.find(ptr);
    if (it == g_alloc_sizes.end()) return;
    uint32_t sz = it->second;
    g_alloc_sizes.erase(it);
    free_insert_coalesce(ptr, sz);
}

uint32_t guest_malloc(uint32_t size) {
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    return guest_malloc_locked(size);
}

uint32_t guest_calloc(uint32_t nmemb, uint32_t size) {
    uint64_t total = static_cast<uint64_t>(nmemb) * size;
    if (total > 0x40000000ULL) return 0;
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    uint32_t p = guest_malloc_locked(static_cast<uint32_t>(total));
    if (p && total) {
        std::memset(g_guest_base + p, 0, static_cast<size_t>(total));
    }
    return p;
}

uint32_t guest_realloc(uint32_t ptr, uint32_t new_size) {
    if (!ptr) return guest_malloc(new_size);
    if (new_size == 0) {
        guest_free(ptr);
        return 0;
    }
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    auto it = g_alloc_sizes.find(ptr);
    if (it == g_alloc_sizes.end()) return 0;
    uint32_t old_sz = it->second;
    uint32_t old_usable = (old_sz > 16u) ? (old_sz - 16u) : old_sz;
    if (new_size <= old_usable) return ptr;

    uint32_t np = guest_malloc_aligned_locked(16u, new_size);
    if (!np) return 0;
    std::memcpy(g_guest_base + np, g_guest_base + ptr, old_usable);
    guest_free_locked(ptr);
    return np;
}

void guest_free(uint32_t ptr) {
    if (!ptr) return;
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    guest_free_locked(ptr);
}

uint32_t guest_memalign(uint32_t align, uint32_t size) {
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    return guest_malloc_aligned_locked(align, size);
}

uint32_t guest_strdup(const char* s) {
    if (!s) return 0;
    size_t len = std::strlen(s) + 1;
    uint32_t p = guest_malloc(static_cast<uint32_t>(len));
    if (p) std::memcpy(g_guest_base + p, s, len);
    return p;
}

uint32_t guest_mmap(uint32_t addr_hint, uint32_t length, int prot, int flags, int fd, int64_t offset) {
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    uint32_t len = align_up(length ? length : 4096, MMAP_PAGE_UNIT);

    uint32_t chosen = 0;
    if ((flags & MAP_FIXED) && addr_hint >= GUEST_ELF_BASE && addr_hint + len <= GUEST_THREAD_BASE) {
        chosen = addr_hint & ~4095u;
    } else {
        // Find free gap in [GUEST_MMAP_BASE, GUEST_MMAP_END)
        uint32_t cur = GUEST_MMAP_BASE;
        std::sort(g_mmap_ranges.begin(), g_mmap_ranges.end(),
                  [](const MmapRange& a, const MmapRange& b) { return a.start < b.start; });
        for (const auto& r : g_mmap_ranges) {
            if (cur + len <= r.start) {
                chosen = cur;
                break;
            }
            if (r.start + r.size > cur) cur = r.start + r.size;
        }
        if (!chosen && cur + len <= GUEST_MMAP_END) {
            chosen = cur;
        }
    }
    if (!chosen) return static_cast<uint32_t>(-1);

    int host_flags = (flags & ~(MAP_FIXED)) | MAP_FIXED;
    void* p = mmap(g_guest_base + chosen, len, prot, host_flags, fd, static_cast<off_t>(offset));
    if (p == MAP_FAILED) return static_cast<uint32_t>(-1);

    if (!(flags & MAP_FIXED)) {
        g_mmap_ranges.push_back({chosen, len});
    }
    return chosen;
}

int guest_munmap(uint32_t addr, uint32_t length) {
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    uint32_t start = addr & ~4095u;
    uint32_t len = align_up(length, 4096);
    if (start >= GUEST_MMAP_BASE && start + len <= GUEST_MMAP_END) {
        // Replace with PROT_NONE reservation so 4 GB VA stays intact
        mmap(g_guest_base + start, len, PROT_NONE, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        g_mmap_ranges.erase(
            std::remove_if(g_mmap_ranges.begin(), g_mmap_ranges.end(),
                           [start, len](const MmapRange& r) {
                               return r.start >= start && r.start + r.size <= start + len;
                           }),
            g_mmap_ranges.end());
    }
    return 0;
}

uint32_t guest_mremap(uint32_t old_addr, uint32_t old_size, uint32_t new_size, int /*flags*/) {
    uint32_t new_addr = guest_mmap(0, new_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (new_addr == static_cast<uint32_t>(-1)) return new_addr;
    uint32_t copy_sz = std::min(old_size, new_size);
    if (copy_sz && old_addr) {
        std::memcpy(g_guest_base + new_addr, g_guest_base + old_addr, copy_sz);
    }
    guest_munmap(old_addr, old_size);
    return new_addr;
}

ThreadSlot* alloc_thread_slot() {
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    for (uint32_t i = 0; i < GUEST_MAX_THREADS; ++i) {
        if (!g_thread_slots[i].in_use) {
            ThreadSlot& s = g_thread_slots[i];
            void* p = mmap(g_guest_base + s.stack_base, GUEST_THREAD_SLOT_SZ,
                           PROT_READ | PROT_WRITE, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) return nullptr;
            s.in_use = true;
            // Bionic32 TLS slot[0] points to self, slot[1] = thread id
            uint32_t* tls = reinterpret_cast<uint32_t*>(g_guest_base + s.tls_base);
            tls[0] = s.tls_base;
            tls[1] = static_cast<uint32_t>(s.slot_id);
            return &s;
        }
    }
    return nullptr;
}

void free_thread_slot(ThreadSlot* slot) {
    if (!slot) return;
    std::lock_guard<std::mutex> lock(g_mem_mutex);
    slot->in_use = false;
    mmap(g_guest_base + slot->stack_base, GUEST_THREAD_SLOT_SZ,
         PROT_NONE, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
}

namespace {
std::mutex g_opaque_mutex;
std::unordered_map<uintptr_t, uint32_t> g_opaque_to_32;
std::vector<uintptr_t> g_opaque_from_32 = {0};
} // namespace

uint32_t intern_opaque_handle(void* host_ptr) {
    if (!host_ptr) return 0;
    uintptr_t v = reinterpret_cast<uintptr_t>(host_ptr);
    std::lock_guard<std::mutex> lock(g_opaque_mutex);
    auto it = g_opaque_to_32.find(v);
    if (it != g_opaque_to_32.end()) return it->second;
    uint32_t h = static_cast<uint32_t>(g_opaque_from_32.size());
    g_opaque_from_32.push_back(v);
    g_opaque_to_32[v] = h;
    return h;
}

void* lookup_opaque_handle(uint32_t handle) {
    if (!handle) return nullptr;
    std::lock_guard<std::mutex> lock(g_opaque_mutex);
    if (handle < g_opaque_from_32.size()) {
        return reinterpret_cast<void*>(g_opaque_from_32[handle]);
    }
    return nullptr;
}

void erase_opaque_handle(uint32_t handle) {
    if (!handle) return;
    std::lock_guard<std::mutex> lock(g_opaque_mutex);
    if (handle < g_opaque_from_32.size()) {
        uintptr_t v = g_opaque_from_32[handle];
        if (v) g_opaque_to_32.erase(v);
        g_opaque_from_32[handle] = 0;
    }
}

} // namespace tinydroid32
