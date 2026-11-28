#pragma once

#include <cstddef>
#include <cstdint>

namespace tinydroid32 {

// 4 GB guest address space layout
constexpr uint32_t GUEST_HLE_THUNK_BASE  = 0x0F000000u;
constexpr uint32_t GUEST_HLE_THUNK_SIZE  = 0x00100000u; // 1 MB (up to 262144 thunks)
constexpr uint32_t HLE_RETURN_SENTINEL   = 0x0F000000u; // SVC #0

constexpr uint32_t GUEST_HLE_DATA_BASE   = 0x0F200000u;
constexpr uint32_t GUEST_HLE_DATA_SIZE   = 0x00400000u; // 4 MB static data + interned strings

constexpr uint32_t GUEST_ELF_BASE        = 0x10000000u;
constexpr uint32_t GUEST_ELF_END         = 0x3F000000u;

constexpr uint32_t GUEST_HEAP_BASE       = 0x40000000u;
constexpr uint32_t GUEST_HEAP_END        = 0xC0000000u; // 2 GB heap

constexpr uint32_t GUEST_MMAP_BASE       = 0xC0000000u;
constexpr uint32_t GUEST_MMAP_END        = 0xDF000000u; // ~496 MB mmap region

constexpr uint32_t GUEST_THREAD_BASE     = 0xE0000000u;
constexpr uint32_t GUEST_THREAD_SLOT_SZ  = 0x00210000u; // 2 MB stack + 64 KB TLS per slot
constexpr uint32_t GUEST_MAX_THREADS     = 128;

extern uint8_t* g_guest_base;

bool init_guest_memory();
void shutdown_guest_memory();

inline void* guest_to_host(uint32_t addr) {
    if (addr == 0) return nullptr;
    return g_guest_base + addr;
}

inline const void* guest_to_host_const(uint32_t addr) {
    if (addr == 0) return nullptr;
    return g_guest_base + addr;
}

inline uint32_t host_to_guest(const void* ptr) {
    if (!ptr) return 0;
    uintptr_t p = reinterpret_cast<uintptr_t>(ptr);
    uintptr_t b = reinterpret_cast<uintptr_t>(g_guest_base);
    if (p >= b && p < b + (1ULL << 32)) {
        return static_cast<uint32_t>(p - b);
    }
    return 0;
}

inline const char* guest_str(uint32_t addr) {
    return addr ? reinterpret_cast<const char*>(g_guest_base + addr) : nullptr;
}

inline char* guest_str_mut(uint32_t addr) {
    return addr ? reinterpret_cast<char*>(g_guest_base + addr) : nullptr;
}

template <typename T>
inline T guest_read(uint32_t addr) {
    T val{};
    if (addr) {
        __builtin_memcpy(&val, g_guest_base + addr, sizeof(T));
    }
    return val;
}

template <typename T>
inline void guest_write(uint32_t addr, const T& val) {
    if (addr) {
        __builtin_memcpy(g_guest_base + addr, &val, sizeof(T));
    }
}

// Map anonymous RWX/RW pages at specific guest address
bool guest_map_fixed(uint32_t addr, uint32_t size, int prot);
bool guest_protect(uint32_t addr, uint32_t size, int prot);

// ELF region allocator (page-aligned)
uint32_t guest_alloc_elf_space(uint32_t size, uint32_t align = 4096);

// HLE static data pool allocator (thread-safe bump allocator in 0x0F200000..0x0F600000)
uint32_t guest_alloc_hle_data(uint32_t size, uint32_t align = 8);
uint32_t guest_intern_string(const char* str);

// Guest heap allocator (in 0x40000000..0xC0000000)
uint32_t guest_malloc(uint32_t size);
uint32_t guest_calloc(uint32_t nmemb, uint32_t size);
uint32_t guest_realloc(uint32_t ptr, uint32_t new_size);
void     guest_free(uint32_t ptr);
uint32_t guest_memalign(uint32_t align, uint32_t size);
uint32_t guest_strdup(const char* s);

// Guest mmap/munmap/mremap (in 0xC0000000..0xDF000000)
uint32_t guest_mmap(uint32_t addr_hint, uint32_t length, int prot, int flags, int fd, int64_t offset);
int      guest_munmap(uint32_t addr, uint32_t length);
uint32_t guest_mremap(uint32_t old_addr, uint32_t old_size, uint32_t new_size, int flags);

// Thread stack & TLS slot allocator
struct ThreadSlot {
    int slot_id;
    uint32_t stack_base;
    uint32_t stack_top;
    uint32_t tls_base;
    bool in_use;
};
ThreadSlot* alloc_thread_slot();
void free_thread_slot(ThreadSlot* slot);

// Helper to write a 32-bit SVC thunk at HLE thunk slot `idx`
uint32_t guest_register_svc_slot(uint32_t idx);

// Shared 64-bit <-> 32-bit opaque host pointer handle table
uint32_t intern_opaque_handle(void* host_ptr);
void*    lookup_opaque_handle(uint32_t handle);
void     erase_opaque_handle(uint32_t handle);

} // namespace tinydroid32
