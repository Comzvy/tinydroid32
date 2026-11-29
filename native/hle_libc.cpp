#include "cpu_thread.h"
#include "elf32_loader.h"
#include "guest_mem.h"

#include <android/log.h>
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <cwchar>
#include <cwctype>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <grp.h>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <sched.h>
#include <semaphore.h>
#include <signal.h>
#include <string>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/ptrace.h>
#include <sys/prctl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>
#include <utime.h>
#include <vector>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "TinyDroid32", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "TinyDroid32", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "TinyDroid32", __VA_ARGS__)

namespace tinydroid32 {

namespace {
std::mutex g_data_sym_mutex;
std::unordered_map<std::string, uint32_t> g_hle_data_syms;
} // namespace

void register_hle_data_symbol(const char* name, uint32_t guest_addr) {
    std::lock_guard<std::mutex> lock(g_data_sym_mutex);
    g_hle_data_syms[name] = guest_addr;
}

uint32_t find_hle_data_symbol(const char* name) {
    std::lock_guard<std::mutex> lock(g_data_sym_mutex);
    auto it = g_hle_data_syms.find(name);
    return (it != g_hle_data_syms.end()) ? it->second : 0;
}

namespace {

// ---------- Exact 32-bit Bionic ABI Structs ----------
struct BionicStat32 {
    uint64_t st_dev;
    uint32_t __pad0;
    uint32_t __st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint32_t __pad3;
    int64_t  st_size;
    uint32_t st_blksize;
    uint64_t st_blocks;
    uint32_t b_atime_sec;
    uint32_t b_atime_nsec;
    uint32_t b_mtime_sec;
    uint32_t b_mtime_nsec;
    uint32_t b_ctime_sec;
    uint32_t b_ctime_nsec;
    uint64_t st_ino;
};
static_assert(sizeof(BionicStat32) == 104, "BionicStat32 size mismatch");

struct BionicDirent32 {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[256];
};

struct BionicStatfs32 {
    uint32_t f_type;
    uint32_t f_bsize;
    uint64_t f_blocks;
    uint64_t f_bfree;
    uint64_t f_bavail;
    uint64_t f_files;
    uint64_t f_ffree;
    int32_t  f_fsid[2];
    uint32_t f_namelen;
    uint32_t f_frsize;
    uint32_t f_flags;
    uint32_t f_spare[4];
};

struct BionicTimeval32 { int32_t tv_sec; int32_t tv_usec; };
struct BionicTimespec32 { int32_t tv_sec; int32_t tv_nsec; };
struct BionicTm32 {
    int32_t tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year;
    int32_t tm_wday, tm_yday, tm_isdst;
    int32_t tm_gmtoff;
    uint32_t tm_zone;
};

struct BionicAddrinfo32 {
    int32_t  ai_flags;
    int32_t  ai_family;
    int32_t  ai_socktype;
    int32_t  ai_protocol;
    uint32_t ai_addrlen;
    uint32_t ai_canonname;
    uint32_t ai_addr;
    uint32_t ai_next;
};

static void fill_stat32(uint32_t dst_va, const struct stat& st) {
    if (!dst_va) return;
    BionicStat32 s{};
    s.st_dev = st.st_dev;
    s.__st_ino = static_cast<uint32_t>(st.st_ino);
    s.st_mode = st.st_mode;
    s.st_nlink = st.st_nlink;
    s.st_uid = st.st_uid;
    s.st_gid = st.st_gid;
    s.st_rdev = st.st_rdev;
    s.st_size = st.st_size;
    s.st_blksize = static_cast<uint32_t>(st.st_blksize);
    s.st_blocks = static_cast<uint64_t>(st.st_blocks);
    s.b_atime_sec = static_cast<uint32_t>(st.st_atime);
    s.b_atime_nsec = static_cast<uint32_t>(st.st_atim.tv_nsec);
    s.b_mtime_sec = static_cast<uint32_t>(st.st_mtime);
    s.b_mtime_nsec = static_cast<uint32_t>(st.st_mtim.tv_nsec);
    s.b_ctime_sec = static_cast<uint32_t>(st.st_ctime);
    s.b_ctime_nsec = static_cast<uint32_t>(st.st_ctim.tv_nsec);
    s.st_ino = st.st_ino;
    guest_write(dst_va, s);
}

static void tm_host_to_guest(uint32_t dst_va, const struct tm& t) {
    BionicTm32 g{};
    g.tm_sec = t.tm_sec; g.tm_min = t.tm_min; g.tm_hour = t.tm_hour;
    g.tm_mday = t.tm_mday; g.tm_mon = t.tm_mon; g.tm_year = t.tm_year;
    g.tm_wday = t.tm_wday; g.tm_yday = t.tm_yday; g.tm_isdst = t.tm_isdst;
    g.tm_gmtoff = static_cast<int32_t>(t.tm_gmtoff);
    g.tm_zone = guest_intern_string(t.tm_zone ? t.tm_zone : "UTC");
    guest_write(dst_va, g);
}

static void tm_guest_to_host(uint32_t src_va, struct tm& t) {
    BionicTm32 g = guest_read<BionicTm32>(src_va);
    std::memset(&t, 0, sizeof(t));
    t.tm_sec = g.tm_sec; t.tm_min = g.tm_min; t.tm_hour = g.tm_hour;
    t.tm_mday = g.tm_mday; t.tm_mon = g.tm_mon; t.tm_year = g.tm_year;
    t.tm_wday = g.tm_wday; t.tm_yday = g.tm_yday; t.tm_isdst = g.tm_isdst;
    t.tm_gmtoff = g.tm_gmtoff;
}

inline void set_guest_errno(GuestThread& t, int err) {
    t.guest_errno_ref() = static_cast<uint32_t>(err);
    if (t.tls_base()) guest_write<int32_t>(t.tls_base() + 8, err);
}
constexpr uint32_t BIONIC_FILE_SIZE = 84;
uint32_t g_sF_va = 0;
std::mutex g_file_mutex;
std::unordered_map<uint32_t, FILE*> g_file_map;

static FILE* guest_to_file(uint32_t fp_va) {
    if (!fp_va) return nullptr;
    if (fp_va == g_sF_va) return stdin;
    if (fp_va == g_sF_va + BIONIC_FILE_SIZE) return stdout;
    if (fp_va == g_sF_va + 2 * BIONIC_FILE_SIZE) return stderr;
    std::lock_guard<std::mutex> lock(g_file_mutex);
    auto it = g_file_map.find(fp_va);
    return (it != g_file_map.end()) ? it->second : nullptr;
}

static void sync_guest_file(uint32_t va, FILE* f) {
    if (!va || !f) return;
    int16_t flags = 0;
    if (std::feof(f)) flags |= 0x0020;   // Bionic __SEOF
    if (std::ferror(f)) flags |= 0x0040; // Bionic __SERR
    guest_write<int16_t>(va + 12, flags);
    guest_write<int16_t>(va + 14, static_cast<int16_t>(fileno(f)));
}

static uint32_t alloc_guest_file(FILE* f) {
    if (!f) return 0;
    uint32_t va = guest_malloc(BIONIC_FILE_SIZE);
    if (!va) { std::fclose(f); return 0; }
    std::memset(guest_to_host(va), 0, BIONIC_FILE_SIZE);
    sync_guest_file(va, f);
    std::lock_guard<std::mutex> lock(g_file_mutex);
    g_file_map[va] = f;
    return va;
}

// ---------- ARM32 AAPCS Varargs Reader ----------
struct AapcsVaReader {
    GuestThread& t;
    uint32_t reg_idx = 0;
    uint32_t stack_va = 0;
    bool from_va_list = false;

    // Direct call mode (start_reg = 0..4)
    AapcsVaReader(GuestThread& thr, uint32_t start_reg) : t(thr), reg_idx(start_reg) {
        stack_va = t.get_sp();
        from_va_list = false;
    }

    // va_list mode (ARM32 AAPCS: va_list is just `uint32_t __ap`)
    static AapcsVaReader from_valist(GuestThread& thr, uint32_t va_ap) {
        AapcsVaReader r(thr, 4);
        r.stack_va = va_ap;
        r.from_va_list = true;
        return r;
    }

    uint32_t next_u32() {
        if (!from_va_list && reg_idx < 4) {
            return t.get_reg(reg_idx++);
        }
        uint32_t v = guest_read<uint32_t>(stack_va);
        stack_va += 4;
        return v;
    }

    uint64_t next_u64() {
        if (!from_va_list && reg_idx < 4) {
            if (reg_idx & 1u) ++reg_idx; // 8-byte alignment in registers
            if (reg_idx <= 2) {
                uint64_t lo = t.get_reg(reg_idx++);
                uint64_t hi = t.get_reg(reg_idx++);
                return lo | (hi << 32);
            }
            reg_idx = 4; // spill to stack
        }
        if (stack_va & 7u) stack_va += 4; // 8-byte alignment on stack
        uint64_t v = guest_read<uint64_t>(stack_va);
        stack_va += 8;
        return v;
    }

    double next_f64() {
        uint64_t bits = next_u64();
        double d;
        std::memcpy(&d, &bits, 8);
        return d;
    }
};

static int guest_vsnprintf_core(char* out, size_t out_sz, const char* fmt, AapcsVaReader va) {
    if (!fmt) return 0;
    size_t pos = 0;
    auto emit = [&](const char* s, size_t n) {
        for (size_t i = 0; i < n; ++i) {
            if (out && pos + 1 < out_sz) out[pos] = s[i];
            ++pos;
        }
    };
    auto emit_ch = [&](char c) {
        if (out && pos + 1 < out_sz) out[pos] = c;
        ++pos;
    };

    while (*fmt) {
        if (*fmt != '%') {
            emit_ch(*fmt++);
            continue;
        }
        const char* spec_start = fmt++;
        if (*fmt == '%') { emit_ch(*fmt++); continue; }

        char spec[64];
        size_t si = 0;
        spec[si++] = '%';

        // flags
        while (*fmt && std::strchr("-+ #0", *fmt) && si < 50) spec[si++] = *fmt++;
        // width
        if (*fmt == '*') {
            int w = static_cast<int>(va.next_u32());
            si += static_cast<size_t>(std::snprintf(spec + si, sizeof(spec) - si, "%d", w));
            ++fmt;
        } else {
            while (*fmt >= '0' && *fmt <= '9' && si < 50) spec[si++] = *fmt++;
        }
        // precision
        if (*fmt == '.') {
            spec[si++] = *fmt++;
            if (*fmt == '*') {
                int p = static_cast<int>(va.next_u32());
                si += static_cast<size_t>(std::snprintf(spec + si, sizeof(spec) - si, "%d", p));
                ++fmt;
            } else {
                while (*fmt >= '0' && *fmt <= '9' && si < 50) spec[si++] = *fmt++;
            }
        }
        // length modifier
        int len_mod = 0; // 1=h, 2=hh, 3=l, 4=ll, 5=z
        if (*fmt == 'h') {
            spec[si++] = *fmt++;
            if (*fmt == 'h') { spec[si++] = *fmt++; len_mod = 2; }
            else len_mod = 1;
        } else if (*fmt == 'l') {
            spec[si++] = *fmt++;
            if (*fmt == 'l') { spec[si++] = *fmt++; len_mod = 4; }
            else len_mod = 3;
        } else if (*fmt == 'j') {
            spec[si++] = *fmt++;
            len_mod = 4; // intmax_t / uintmax_t is 64-bit on ARM32
        } else if (*fmt == 'z' || *fmt == 't') {
            spec[si++] = *fmt++;
            len_mod = 3;
        }
        if (!*fmt) break;
        char conv = *fmt++;
        spec[si++] = conv;
        spec[si] = '\0';

        char tmp[512];
        if (conv == 's') {
            uint32_t s_va = va.next_u32();
            const char* s = s_va ? guest_str(s_va) : "(null)";
            int n = std::snprintf(nullptr, 0, spec, s);
            if (n > 0) {
                if (n < static_cast<int>(sizeof(tmp))) {
                    std::snprintf(tmp, sizeof(tmp), spec, s);
                    emit(tmp, static_cast<size_t>(n));
                } else {
                    std::vector<char> big(static_cast<size_t>(n) + 1);
                    std::snprintf(big.data(), big.size(), spec, s);
                    emit(big.data(), static_cast<size_t>(n));
                }
            }
        } else if (conv == 'p') {
            uint32_t p = va.next_u32();
            int n = std::snprintf(tmp, sizeof(tmp), "0x%x", p);
            if (n > 0) emit(tmp, static_cast<size_t>(n));
        } else if (conv == 'n') {
            uint32_t ptr_va = va.next_u32();
            if (ptr_va) guest_write<int32_t>(ptr_va, static_cast<int32_t>(pos));
        } else if (std::strchr("fFeEgGaA", conv)) {
            double d = va.next_f64();
            int n = std::snprintf(tmp, sizeof(tmp), spec, d);
            if (n > 0) emit(tmp, static_cast<size_t>(n));
        } else if (len_mod == 4) {
            uint64_t v = va.next_u64();
            int n = std::snprintf(tmp, sizeof(tmp), spec, v);
            if (n > 0) emit(tmp, static_cast<size_t>(n));
        } else if (len_mod == 3) {
            uint32_t raw = va.next_u32();
            int n = 0;
            if (conv == 'd' || conv == 'i') {
                n = std::snprintf(tmp, sizeof(tmp), spec, static_cast<long>(static_cast<int32_t>(raw)));
            } else if (conv == 'u' || conv == 'x' || conv == 'X' || conv == 'o') {
                n = std::snprintf(tmp, sizeof(tmp), spec, static_cast<unsigned long>(raw));
            } else {
                n = std::snprintf(tmp, sizeof(tmp), spec, raw);
            }
            if (n > 0) emit(tmp, static_cast<size_t>(n));
        } else {
            uint32_t v = va.next_u32();
            int n = std::snprintf(tmp, sizeof(tmp), spec, v);
            if (n > 0) emit(tmp, static_cast<size_t>(n));
        }
        (void)spec_start;
    }
    if (out && out_sz > 0) {
        out[pos < out_sz ? pos : out_sz - 1] = '\0';
    }
    return static_cast<int>(pos);
}

// ---------- Memory & String HLE ----------
void hle_malloc(GuestThread& t) { t.ret_u32(guest_malloc(t.get_reg(0))); }
void hle_calloc(GuestThread& t) { t.ret_u32(guest_calloc(t.get_reg(0), t.get_reg(1))); }
void hle_realloc(GuestThread& t) { t.ret_u32(guest_realloc(t.get_reg(0), t.get_reg(1))); }
void hle_free(GuestThread& t) { guest_free(t.get_reg(0)); }
void hle_strdup(GuestThread& t) { t.ret_u32(guest_strdup(guest_str(t.get_reg(0)))); }

void hle_mmap(GuestThread& t) {
    uint32_t len = t.get_reg(1);
    int prot = static_cast<int>(t.get_reg(2));
    int flags = static_cast<int>(t.get_reg(3));
    int fd = static_cast<int>(guest_read<int32_t>(t.get_sp()));
    int32_t off = guest_read<int32_t>(t.get_sp() + 4);
    uint32_t r = guest_mmap(t.get_reg(0), len, prot, flags, fd, off);
    if (r == static_cast<uint32_t>(-1)) set_guest_errno(t, errno);
    t.ret_u32(r);
}
void hle_munmap(GuestThread& t) { int r = guest_munmap(t.get_reg(0), t.get_reg(1)); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_mremap(GuestThread& t) {
    uint32_t r = guest_mremap(t.get_reg(0), t.get_reg(1), t.get_reg(2), static_cast<int>(t.get_reg(3)));
    if (r == static_cast<uint32_t>(-1)) set_guest_errno(t, errno);
    t.ret_u32(r);
}
void hle_mlock(GuestThread& t) { int r = mlock(guest_to_host_const(t.get_reg(0)), t.get_reg(1)); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_munlock(GuestThread& t) { int r = munlock(guest_to_host_const(t.get_reg(0)), t.get_reg(1)); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_mprotect(GuestThread& t) {
    uint32_t addr = t.get_reg(0);
    uint32_t len = t.get_reg(1);
    int prot = static_cast<int>(t.get_reg(2));
    bool ok = guest_protect(addr, len, prot);
    if (ok && (prot & PROT_EXEC)) {
        invalidate_jit_cache_range(addr, len);
    }
    if (!ok) set_guest_errno(t, errno);
    t.ret_s32(ok ? 0 : -1);
}
void hle_madvise(GuestThread& t) {
    int r = madvise(guest_to_host(t.get_reg(0)), t.get_reg(1), static_cast<int>(t.get_reg(2)));
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}

void hle_memalign(GuestThread& t) { t.ret_u32(guest_memalign(t.get_reg(0), t.get_reg(1))); }
void hle_posix_memalign(GuestThread& t) {
    uint32_t out_va = t.get_reg(0);
    uint32_t align = t.get_reg(1);
    uint32_t size = t.get_reg(2);
    if (align < 4 || (align & (align - 1)) != 0) { t.ret_s32(EINVAL); return; }
    uint32_t p = guest_memalign(align, size ? size : 1);
    if (!p) { t.ret_s32(ENOMEM); return; }
    if (out_va) guest_write<uint32_t>(out_va, p);
    t.ret_s32(0);
}
void hle_mallinfo(GuestThread& t) {
    // ARM32 AAPCS struct return > 4 bytes: r0 = sret pointer (40 bytes)
    uint32_t sret_va = t.get_reg(0);
    if (sret_va) std::memset(guest_to_host(sret_va), 0, 40);
    t.ret_u32(sret_va);
}
void hle_cxx_new(GuestThread& t) { t.ret_u32(guest_malloc(t.get_reg(0) ? t.get_reg(0) : 1)); }
void hle_cxx_delete(GuestThread& t) { guest_free(t.get_reg(0)); }
void hle_cxa_pure_virtual(GuestThread& t) {
    LOGE("Guest called __cxa_pure_virtual! LR=0x%08x", t.get_lr());
}

void hle_memcpy(GuestThread& t) { std::memcpy(guest_to_host(t.get_reg(0)), guest_to_host_const(t.get_reg(1)), t.get_reg(2)); t.ret_u32(t.get_reg(0)); }
void hle_memmove(GuestThread& t) { std::memmove(guest_to_host(t.get_reg(0)), guest_to_host_const(t.get_reg(1)), t.get_reg(2)); t.ret_u32(t.get_reg(0)); }
void hle_memset(GuestThread& t) { std::memset(guest_to_host(t.get_reg(0)), static_cast<int>(t.get_reg(1)), t.get_reg(2)); t.ret_u32(t.get_reg(0)); }
// Note: ARM EABI __aeabi_memset takes (dst, n, c) — reversed from standard memset(dst, c, n)!
void hle_aeabi_memset(GuestThread& t) { std::memset(guest_to_host(t.get_reg(0)), static_cast<int>(t.get_reg(2)) & 0xFF, t.get_reg(1)); }
void hle_aeabi_memclr(GuestThread& t) { std::memset(guest_to_host(t.get_reg(0)), 0, t.get_reg(1)); }
void hle_memchr(GuestThread& t) { t.ret_u32(host_to_guest(std::memchr(guest_to_host_const(t.get_reg(0)), static_cast<int>(t.get_reg(1)), t.get_reg(2)))); }
void hle_memmem(GuestThread& t) {
    const void* hay = guest_to_host_const(t.get_reg(0));
    uint32_t hlen = t.get_reg(1);
    const void* needle = guest_to_host_const(t.get_reg(2));
    uint32_t nlen = t.get_reg(3);
    if (!hay || !needle) { t.ret_u32(0); return; }
    t.ret_u32(host_to_guest(memmem(hay, hlen, needle, nlen)));
}
void hle_memcmp(GuestThread& t) { t.ret_s32(std::memcmp(guest_to_host_const(t.get_reg(0)), guest_to_host_const(t.get_reg(1)), t.get_reg(2))); }

void hle_strlen(GuestThread& t) { const char* s = guest_str(t.get_reg(0)); t.ret_u32(s ? static_cast<uint32_t>(std::strlen(s)) : 0); }
void hle_strcpy(GuestThread& t) { std::strcpy(guest_str_mut(t.get_reg(0)), guest_str(t.get_reg(1))); t.ret_u32(t.get_reg(0)); }
void hle_strncpy(GuestThread& t) { std::strncpy(guest_str_mut(t.get_reg(0)), guest_str(t.get_reg(1)), t.get_reg(2)); t.ret_u32(t.get_reg(0)); }
void hle_strcat(GuestThread& t) { std::strcat(guest_str_mut(t.get_reg(0)), guest_str(t.get_reg(1))); t.ret_u32(t.get_reg(0)); }
void hle_strncat(GuestThread& t) { std::strncat(guest_str_mut(t.get_reg(0)), guest_str(t.get_reg(1)), t.get_reg(2)); t.ret_u32(t.get_reg(0)); }
void hle_strlcat(GuestThread& t) { t.ret_u32(static_cast<uint32_t>(strlcat(guest_str_mut(t.get_reg(0)), guest_str(t.get_reg(1)), t.get_reg(2)))); }
void hle_strspn(GuestThread& t) { t.ret_u32(static_cast<uint32_t>(std::strspn(guest_str(t.get_reg(0)), guest_str(t.get_reg(1))))); }
void hle_strcspn(GuestThread& t) { t.ret_u32(static_cast<uint32_t>(std::strcspn(guest_str(t.get_reg(0)), guest_str(t.get_reg(1))))); }
void hle_strcmp(GuestThread& t) { t.ret_s32(std::strcmp(guest_str(t.get_reg(0)), guest_str(t.get_reg(1)))); }
void hle_strncmp(GuestThread& t) { t.ret_s32(std::strncmp(guest_str(t.get_reg(0)), guest_str(t.get_reg(1)), t.get_reg(2))); }
void hle_strcasecmp(GuestThread& t) { t.ret_s32(strcasecmp(guest_str(t.get_reg(0)), guest_str(t.get_reg(1)))); }
void hle_strncasecmp(GuestThread& t) { t.ret_s32(strncasecmp(guest_str(t.get_reg(0)), guest_str(t.get_reg(1)), t.get_reg(2))); }
void hle_strchr(GuestThread& t) { t.ret_u32(host_to_guest(std::strchr(guest_str(t.get_reg(0)), static_cast<int>(t.get_reg(1))))); }
void hle_strrchr(GuestThread& t) { t.ret_u32(host_to_guest(std::strrchr(guest_str(t.get_reg(0)), static_cast<int>(t.get_reg(1))))); }
void hle_strstr(GuestThread& t) { t.ret_u32(host_to_guest(std::strstr(guest_str(t.get_reg(0)), guest_str(t.get_reg(1))))); }
void hle_strpbrk(GuestThread& t) { t.ret_u32(host_to_guest(std::strpbrk(guest_str(t.get_reg(0)), guest_str(t.get_reg(1))))); }
void hle_strcoll(GuestThread& t) { t.ret_s32(std::strcoll(guest_str(t.get_reg(0)), guest_str(t.get_reg(1)))); }
void hle_strxfrm(GuestThread& t) { t.ret_u32(static_cast<uint32_t>(std::strxfrm(guest_str_mut(t.get_reg(0)), guest_str(t.get_reg(1)), t.get_reg(2)))); }
void hle_strtok(GuestThread& t) { t.ret_u32(host_to_guest(std::strtok(guest_str_mut(t.get_reg(0)), guest_str(t.get_reg(1))))); }
void hle_strtok_r(GuestThread& t) {
    uint32_t save_va = t.get_reg(2);
    char* save = save_va ? guest_str_mut(guest_read<uint32_t>(save_va)) : nullptr;
    char* res = strtok_r(guest_str_mut(t.get_reg(0)), guest_str(t.get_reg(1)), &save);
    if (save_va) guest_write<uint32_t>(save_va, host_to_guest(save));
    t.ret_u32(host_to_guest(res));
}
void hle_strerror(GuestThread& t) {
    static thread_local uint32_t err_buf = 0;
    if (!err_buf) err_buf = guest_malloc(256);
    std::snprintf(guest_str_mut(err_buf), 256, "%s", std::strerror(static_cast<int>(t.get_reg(0))));
    t.ret_u32(err_buf);
}
void hle_strerror_r(GuestThread& t) {
    char* buf = guest_str_mut(t.get_reg(1));
    uint32_t sz = t.get_reg(2);
    if (buf && sz) std::snprintf(buf, sz, "%s", std::strerror(static_cast<int>(t.get_reg(0))));
    t.ret_s32(0);
}

void hle_atoi(GuestThread& t) { t.ret_s32(std::atoi(guest_str(t.get_reg(0)))); }
void hle_atol(GuestThread& t) { t.ret_s32(static_cast<int32_t>(std::atol(guest_str(t.get_reg(0))))); }
void hle_strtol(GuestThread& t) {
    char* end = nullptr;
    long v = std::strtol(guest_str(t.get_reg(0)), t.get_reg(1) ? &end : nullptr, static_cast<int>(t.get_reg(2)));
    if (t.get_reg(1)) guest_write<uint32_t>(t.get_reg(1), host_to_guest(end));
    t.ret_s32(static_cast<int32_t>(v));
}
void hle_strtoul(GuestThread& t) {
    char* end = nullptr;
    unsigned long v = std::strtoul(guest_str(t.get_reg(0)), t.get_reg(1) ? &end : nullptr, static_cast<int>(t.get_reg(2)));
    if (t.get_reg(1)) guest_write<uint32_t>(t.get_reg(1), host_to_guest(end));
    t.ret_u32(static_cast<uint32_t>(v));
}
void hle_strtoll(GuestThread& t) {
    char* end = nullptr;
    long long v = std::strtoll(guest_str(t.get_reg(0)), t.get_reg(1) ? &end : nullptr, static_cast<int>(t.get_reg(2)));
    if (t.get_reg(1)) guest_write<uint32_t>(t.get_reg(1), host_to_guest(end));
    t.ret_u64(static_cast<uint64_t>(v));
}
void hle_strtoull(GuestThread& t) {
    char* end = nullptr;
    unsigned long long v = std::strtoull(guest_str(t.get_reg(0)), t.get_reg(1) ? &end : nullptr, static_cast<int>(t.get_reg(2)));
    if (t.get_reg(1)) guest_write<uint32_t>(t.get_reg(1), host_to_guest(end));
    t.ret_u64(static_cast<uint64_t>(v));
}
void hle_wcstol(GuestThread& t) {
    wchar_t* end = nullptr;
    const wchar_t* s = static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(0)));
    long v = s ? std::wcstol(s, t.get_reg(1) ? &end : nullptr, static_cast<int>(t.get_reg(2))) : 0;
    if (t.get_reg(1)) guest_write<uint32_t>(t.get_reg(1), host_to_guest(end));
    t.ret_s32(static_cast<int32_t>(v));
}
void hle_strtod(GuestThread& t) {
    char* end = nullptr;
    double v = std::strtod(guest_str(t.get_reg(0)), t.get_reg(1) ? &end : nullptr);
    if (t.get_reg(1)) guest_write<uint32_t>(t.get_reg(1), host_to_guest(end));
    t.ret_f64(v);
}

// Ctype & wide char
void hle_isalnum(GuestThread& t) { t.ret_s32(std::isalnum(static_cast<int>(t.get_reg(0)))); }
void hle_isalpha(GuestThread& t) { t.ret_s32(std::isalpha(static_cast<int>(t.get_reg(0)))); }
void hle_isgraph(GuestThread& t) { t.ret_s32(std::isgraph(static_cast<int>(t.get_reg(0)))); }
void hle_islower(GuestThread& t) { t.ret_s32(std::islower(static_cast<int>(t.get_reg(0)))); }
void hle_isprint(GuestThread& t) { t.ret_s32(std::isprint(static_cast<int>(t.get_reg(0)))); }
void hle_isspace(GuestThread& t) { t.ret_s32(std::isspace(static_cast<int>(t.get_reg(0)))); }
void hle_isupper(GuestThread& t) { t.ret_s32(std::isupper(static_cast<int>(t.get_reg(0)))); }
void hle_isxdigit(GuestThread& t) { t.ret_s32(std::isxdigit(static_cast<int>(t.get_reg(0)))); }
void hle_tolower(GuestThread& t) { t.ret_s32(std::tolower(static_cast<int>(t.get_reg(0)))); }
void hle_toupper(GuestThread& t) { t.ret_s32(std::toupper(static_cast<int>(t.get_reg(0)))); }
void hle_iswctype(GuestThread& t) { t.ret_s32(std::iswctype(t.get_reg(0), t.get_reg(1))); }
void hle_wctype(GuestThread& t) { t.ret_u32(static_cast<uint32_t>(std::wctype(guest_str(t.get_reg(0))))); }
void hle_towlower(GuestThread& t) { t.ret_u32(std::towlower(t.get_reg(0))); }
void hle_towupper(GuestThread& t) { t.ret_u32(std::towupper(t.get_reg(0))); }
void hle_btowc(GuestThread& t) { t.ret_u32(static_cast<uint32_t>(std::btowc(static_cast<int>(t.get_reg(0))))); }
void hle_wctob(GuestThread& t) { t.ret_s32(std::wctob(t.get_reg(0))); }
void hle_mbrtowc(GuestThread& t) {
    t.ret_u32(static_cast<uint32_t>(std::mbrtowc(static_cast<wchar_t*>(guest_to_host(t.get_reg(0))),
                                                  guest_str(t.get_reg(1)), t.get_reg(2),
                                                  static_cast<mbstate_t*>(guest_to_host(t.get_reg(3))))));
}
void hle_wcrtomb(GuestThread& t) {
    t.ret_u32(static_cast<uint32_t>(std::wcrtomb(guest_str_mut(t.get_reg(0)), t.get_reg(1),
                                                  static_cast<mbstate_t*>(guest_to_host(t.get_reg(2))))));
}
void hle_mbstowcs(GuestThread& t) {
    t.ret_u32(static_cast<uint32_t>(std::mbstowcs(static_cast<wchar_t*>(guest_to_host(t.get_reg(0))),
                                                   guest_str(t.get_reg(1)), t.get_reg(2))));
}
void hle_wcscmp(GuestThread& t) { t.ret_s32(std::wcscmp(static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(0))), static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(1))))); }
void hle_wcscoll(GuestThread& t) { t.ret_s32(std::wcscoll(static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(0))), static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(1))))); }
void hle_wcscpy(GuestThread& t) { std::wcscpy(static_cast<wchar_t*>(guest_to_host(t.get_reg(0))), static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(1)))); t.ret_u32(t.get_reg(0)); }
void hle_wcslen(GuestThread& t) { t.ret_u32(static_cast<uint32_t>(std::wcslen(static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(0)))))); }
void hle_wcsxfrm(GuestThread& t) { t.ret_u32(static_cast<uint32_t>(std::wcsxfrm(static_cast<wchar_t*>(guest_to_host(t.get_reg(0))), static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(1))), t.get_reg(2)))); }
void hle_wcsftime(GuestThread& t) {
    struct tm ht; tm_guest_to_host(t.get_reg(3), ht);
    t.ret_u32(static_cast<uint32_t>(std::wcsftime(static_cast<wchar_t*>(guest_to_host(t.get_reg(0))), t.get_reg(1), static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(2))), &ht)));
}
void hle_wmemchr(GuestThread& t) { t.ret_u32(host_to_guest(std::wmemchr(static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(0))), t.get_reg(1), t.get_reg(2)))); }
void hle_wmemcmp(GuestThread& t) { t.ret_s32(std::wmemcmp(static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(0))), static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(1))), t.get_reg(2))); }
void hle_wmemcpy(GuestThread& t) { std::wmemcpy(static_cast<wchar_t*>(guest_to_host(t.get_reg(0))), static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(1))), t.get_reg(2)); t.ret_u32(t.get_reg(0)); }
void hle_wmemmove(GuestThread& t) { std::wmemmove(static_cast<wchar_t*>(guest_to_host(t.get_reg(0))), static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(1))), t.get_reg(2)); t.ret_u32(t.get_reg(0)); }
void hle_wmemset(GuestThread& t) { std::wmemset(static_cast<wchar_t*>(guest_to_host(t.get_reg(0))), t.get_reg(1), t.get_reg(2)); t.ret_u32(t.get_reg(0)); }

// ---------- Format & Log & Stdio ----------
void hle_vsnprintf(GuestThread& t) {
    t.ret_s32(guest_vsnprintf_core(guest_str_mut(t.get_reg(0)), t.get_reg(1), guest_str(t.get_reg(2)),
                                   AapcsVaReader::from_valist(t, t.get_reg(3))));
}
void hle_snprintf(GuestThread& t) {
    t.ret_s32(guest_vsnprintf_core(guest_str_mut(t.get_reg(0)), t.get_reg(1), guest_str(t.get_reg(2)),
                                   AapcsVaReader(t, 3)));
}
void hle_vsprintf(GuestThread& t) {
    t.ret_s32(guest_vsnprintf_core(guest_str_mut(t.get_reg(0)), 0x7FFFFFFFu, guest_str(t.get_reg(1)),
                                   AapcsVaReader::from_valist(t, t.get_reg(2))));
}
void hle_sprintf(GuestThread& t) {
    t.ret_s32(guest_vsnprintf_core(guest_str_mut(t.get_reg(0)), 0x7FFFFFFFu, guest_str(t.get_reg(1)),
                                   AapcsVaReader(t, 2)));
}
void hle_vfprintf(GuestThread& t) {
    char buf[2048];
    int n = guest_vsnprintf_core(buf, sizeof(buf), guest_str(t.get_reg(1)), AapcsVaReader::from_valist(t, t.get_reg(2)));
    uint32_t va = t.get_reg(0);
    FILE* f = guest_to_file(va);
    if (f == stderr || f == stdout) LOGE("[guest %s] %s", f == stderr ? "stderr" : "stdout", buf);
    else if (f && n > 0) {
        std::fwrite(buf, 1, static_cast<size_t>(std::min<int>(n, sizeof(buf) - 1)), f);
        sync_guest_file(va, f);
    }
    t.ret_s32(n);
}
void hle_fprintf(GuestThread& t) {
    char buf[2048];
    int n = guest_vsnprintf_core(buf, sizeof(buf), guest_str(t.get_reg(1)), AapcsVaReader(t, 2));
    uint32_t va = t.get_reg(0);
    FILE* f = guest_to_file(va);
    if (f == stderr || f == stdout) LOGE("[guest %s] %s", f == stderr ? "stderr" : "stdout", buf);
    else if (f && n > 0) {
        std::fwrite(buf, 1, static_cast<size_t>(std::min<int>(n, sizeof(buf) - 1)), f);
        sync_guest_file(va, f);
    }
    t.ret_s32(n);
}
void hle_printf(GuestThread& t) {
    char buf[2048];
    int n = guest_vsnprintf_core(buf, sizeof(buf), guest_str(t.get_reg(0)), AapcsVaReader(t, 1));
    if (n > 0) LOGI("[guest] %s", buf);
    t.ret_s32(n);
}
void hle_android_log_write(GuestThread& t) {
    t.ret_s32(__android_log_write(static_cast<int>(t.get_reg(0)),
                                  guest_str(t.get_reg(1)),
                                  guest_str(t.get_reg(2))));
}
void hle_android_log_print(GuestThread& t) {
    char buf[1024];
    int n = guest_vsnprintf_core(buf, sizeof(buf), guest_str(t.get_reg(2)), AapcsVaReader(t, 3));
    __android_log_write(static_cast<int>(t.get_reg(0)), guest_str(t.get_reg(1)), buf);
    t.ret_s32(n);
}
void hle_android_log_vprint(GuestThread& t) {
    char buf[1024];
    int n = guest_vsnprintf_core(buf, sizeof(buf), guest_str(t.get_reg(2)), AapcsVaReader::from_valist(t, t.get_reg(3)));
    __android_log_write(static_cast<int>(t.get_reg(0)), guest_str(t.get_reg(1)), buf);
    t.ret_s32(n);
}
void hle_vprintf(GuestThread& t) {
    char buf[2048];
    int n = guest_vsnprintf_core(buf, sizeof(buf), guest_str(t.get_reg(0)), AapcsVaReader::from_valist(t, t.get_reg(1)));
    LOGI("[guest stdout] %s", buf);
    t.ret_s32(n);
}
void hle_vasprintf(GuestThread& t) {
    uint32_t out_ptr_va = t.get_reg(0);
    const char* fmt = guest_str(t.get_reg(1));
    char buf[4096];
    int n = guest_vsnprintf_core(buf, sizeof(buf), fmt, AapcsVaReader::from_valist(t, t.get_reg(2)));
    if (n < 0 || !out_ptr_va) { t.ret_s32(-1); return; }
    uint32_t str_va = guest_malloc(static_cast<uint32_t>(n) + 1);
    if (!str_va) { t.ret_s32(-1); return; }
    std::memcpy(guest_to_host(str_va), buf, static_cast<size_t>(n) + 1);
    guest_write<uint32_t>(out_ptr_va, str_va);
    t.ret_s32(n);
}
void hle_swprintf(GuestThread& t) {
    // Format into ASCII buffer and widen
    char buf[1024];
    wchar_t* dst = static_cast<wchar_t*>(guest_to_host(t.get_reg(0)));
    uint32_t max_len = t.get_reg(1);
    const wchar_t* wfmt = static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(2)));
    char fmt[256]; size_t i = 0;
    while (wfmt && wfmt[i] && i < 255) { fmt[i] = static_cast<char>(wfmt[i]); ++i; }
    fmt[i] = '\0';
    int n = guest_vsnprintf_core(buf, sizeof(buf), fmt, AapcsVaReader(t, 3));
    if (dst && max_len > 0) {
        uint32_t k = 0;
        while (buf[k] && k + 1 < max_len) { dst[k] = static_cast<wchar_t>(buf[k]); ++k; }
        dst[k] = 0;
    }
    t.ret_s32(n);
}

static std::string sanitize_scanf_fmt32(const char* fmt, std::vector<void*>& ptrs, AapcsVaReader& va) {
    std::string out;
    if (!fmt) return out;
    for (const char* p = fmt; *p; ++p) {
        if (*p != '%') {
            out.push_back(*p);
            continue;
        }
        out.push_back('%');
        ++p;
        if (!*p) break;
        if (*p == '%') {
            out.push_back('%');
            continue;
        }
        bool suppress = false;
        if (*p == '*') {
            suppress = true;
            out.push_back(*p++);
        }
        while (*p >= '0' && *p <= '9') out.push_back(*p++);
        if (*p == 'l' && *(p + 1) != 'l') {
            char next = *(p + 1);
            if (next == 'd' || next == 'i' || next == 'u' || next == 'x' || next == 'X' || next == 'o') {
                // 32-bit Bionic long == 32-bit int; strip single 'l' so LP64 host doesn't overwrite 8 bytes
                ++p;
            } else {
                out.push_back(*p++);
            }
        } else {
            while (*p == 'h' || *p == 'l' || *p == 'z' || *p == 'j' || *p == 't') out.push_back(*p++);
        }
        if (*p == '[') {
            out.push_back(*p++);
            if (*p == '^') out.push_back(*p++);
            if (*p == ']') out.push_back(*p++);
            while (*p && *p != ']') out.push_back(*p++);
        }
        if (*p) out.push_back(*p);
        if (!suppress && *p != '\0' && *p != 'n') {
            ptrs.push_back(guest_to_host(va.next_u32()));
        } else if (!suppress && *p == 'n') {
            ptrs.push_back(guest_to_host(va.next_u32()));
        }
    }
    return out;
}

void hle_sscanf(GuestThread& t) {
    const char* src = guest_str(t.get_reg(0));
    const char* fmt = guest_str(t.get_reg(1));
    if (!src || !fmt) { t.ret_s32(-1); return; }
    AapcsVaReader va(t, 2);
    std::vector<void*> ptrs;
    std::string sfmt = sanitize_scanf_fmt32(fmt, ptrs, va);
    auto g = [&](size_t idx) -> void* { return idx < ptrs.size() ? ptrs[idx] : nullptr; };
    int r = std::sscanf(src, sfmt.c_str(), g(0), g(1), g(2), g(3), g(4), g(5), g(6), g(7), g(8), g(9), g(10), g(11));
    t.ret_s32(r);
}

void hle_fscanf(GuestThread& t) {
    uint32_t fva = t.get_reg(0);
    FILE* f = guest_to_file(fva);
    const char* fmt = guest_str(t.get_reg(1));
    if (!f || !fmt) {
        if (!f) set_guest_errno(t, EBADF);
        t.ret_s32(-1);
        return;
    }
    AapcsVaReader va(t, 2);
    std::vector<void*> ptrs;
    std::string sfmt = sanitize_scanf_fmt32(fmt, ptrs, va);
    auto g = [&](size_t idx) -> void* { return idx < ptrs.size() ? ptrs[idx] : nullptr; };
    int r = std::fscanf(f, sfmt.c_str(), g(0), g(1), g(2), g(3), g(4), g(5), g(6), g(7), g(8), g(9), g(10), g(11));
    if (r < 0 && std::ferror(f)) set_guest_errno(t, errno);
    sync_guest_file(fva, f);
    t.ret_s32(r);
}

void hle_rewind(GuestThread& t) {
    uint32_t fva = t.get_reg(0);
    FILE* f = guest_to_file(fva);
    if (f) { std::rewind(f); sync_guest_file(fva, f); }
}

void hle_freopen(GuestThread& t) {
    uint32_t fva = t.get_reg(2);
    FILE* old_f = guest_to_file(fva);
    const char* path = guest_str(t.get_reg(0));
    const char* mode = guest_str(t.get_reg(1));
    FILE* nf = (old_f && path && mode) ? std::freopen(path, mode, old_f) : nullptr;
    if (!nf) {
        set_guest_errno(t, errno);
        t.ret_u32(0);
        return;
    }
    sync_guest_file(fva, nf);
    t.ret_u32(fva);
}

void hle_tmpfile(GuestThread& t) {
    FILE* f = std::tmpfile();
    if (!f) set_guest_errno(t, errno);
    t.ret_u32(alloc_guest_file(f));
}

void hle_tmpnam(GuestThread& t) {
    static thread_local uint32_t tl_tmp_va = 0;
    char buf[L_tmpnam];
    char* res = std::tmpnam(buf);
    if (!res) { t.ret_u32(0); return; }
    uint32_t dst_va = t.get_reg(0);
    if (dst_va) {
        std::strcpy(guest_str_mut(dst_va), res);
        t.ret_u32(dst_va);
    } else {
        if (!tl_tmp_va) tl_tmp_va = guest_malloc(L_tmpnam);
        std::strcpy(guest_str_mut(tl_tmp_va), res);
        t.ret_u32(tl_tmp_va);
    }
}

// Synthetic ARMv7 + NEON /proc/cpuinfo so 32-bit NDK cpufeatures & FMOD detect VFPv3/NEON on ARM64 hosts.
static int open_synthetic_cpuinfo_fd() {
    long ncpu = sysconf(_SC_NPROCESSORS_CONF);
    if (ncpu < 1) ncpu = 1;
    if (ncpu > 8) ncpu = 8;

    std::string body = "Processor\t: ARMv7 Processor rev 1 (v7l)\n";
    for (long i = 0; i < ncpu; ++i) {
        body += "processor\t: " + std::to_string(i) + "\n";
        body += "BogoMIPS\t: 49.15\n";
        body += "Features\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt vfpd32 lpae\n";
        body += "CPU implementer\t: 0x41\n";
        body += "CPU architecture: 7\n";
        body += "CPU variant\t: 0x1\n";
        body += "CPU part\t: 0xd03\n";
        body += "CPU revision\t: 1\n\n";
    }
    body += "Hardware\t: Generic ARMv7\n";

    auto write_all = [](int fd, const char* data, size_t len) {
        size_t off = 0;
        while (off < len) {
            ssize_t w = write(fd, data + off, len - off);
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                break;
            }
            off += static_cast<size_t>(w);
        }
    };

#ifdef SYS_memfd_create
    int fd = static_cast<int>(syscall(SYS_memfd_create, "cpuinfo", 0x0001u /*MFD_CLOEXEC*/));
    if (fd >= 0) {
        write_all(fd, body.data(), body.size());
        lseek(fd, 0, SEEK_SET);
        return fd;
    }
#endif
    int pfd[2] = {-1, -1};
    if (pipe(pfd) == 0) {
        write_all(pfd[1], body.data(), body.size());
        close(pfd[1]);
        return pfd[0];
    }
    return -1;
}

// Stdio file ops
void hle_fopen(GuestThread& t) {
    const char* path = guest_str(t.get_reg(0));
    const char* mode = guest_str(t.get_reg(1));
    if (path && mode && std::strcmp(path, "/proc/cpuinfo") == 0 && mode[0] == 'r') {
        int fd = open_synthetic_cpuinfo_fd();
        if (fd >= 0) {
            FILE* f = fdopen(fd, "r");
            if (!f) {
                int err = errno;
                close(fd);
                set_guest_errno(t, err);
                t.ret_u32(0);
                return;
            }
            t.ret_u32(alloc_guest_file(f));
            return;
        }
    }
    FILE* f = std::fopen(path, mode);
    if (!f) set_guest_errno(t, errno);
    t.ret_u32(alloc_guest_file(f));
}
void hle_fdopen(GuestThread& t) {
    FILE* f = fdopen(static_cast<int>(t.get_reg(0)), guest_str(t.get_reg(1)));
    if (!f) set_guest_errno(t, errno);
    t.ret_u32(alloc_guest_file(f));
}
void hle_popen(GuestThread& t) {
    FILE* f = popen(guest_str(t.get_reg(0)), guest_str(t.get_reg(1)));
    if (!f) set_guest_errno(t, errno);
    t.ret_u32(alloc_guest_file(f));
}
void hle_pclose(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    FILE* f = guest_to_file(va);
    int r = f ? pclose(f) : -1;
    if (r < 0) set_guest_errno(t, f ? errno : EBADF);
    { std::lock_guard<std::mutex> lock(g_file_mutex); g_file_map.erase(va); }
    guest_free(va);
    t.ret_s32(r);
}
void hle_fclose(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    FILE* f = guest_to_file(va);
    int r = f ? std::fclose(f) : -1;
    if (r < 0) set_guest_errno(t, f ? errno : EBADF);
    if (va >= GUEST_HEAP_BASE) {
        { std::lock_guard<std::mutex> lock(g_file_mutex); g_file_map.erase(va); }
        guest_free(va);
    }
    t.ret_s32(r);
}
void hle_fread(GuestThread& t) {
    uint32_t va = t.get_reg(3);
    FILE* f = guest_to_file(va);
    uint32_t r = f ? static_cast<uint32_t>(std::fread(guest_to_host(t.get_reg(0)), t.get_reg(1), t.get_reg(2), f)) : 0;
    if (f) sync_guest_file(va, f);
    if (t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
    t.ret_u32(r);
}
void hle_fwrite(GuestThread& t) {
    uint32_t va = t.get_reg(3);
    FILE* f = guest_to_file(va);
    const void* ptr = guest_to_host_const(t.get_reg(0));
    uint32_t sz = t.get_reg(1), cnt = t.get_reg(2);
    if ((f == stderr || f == stdout) && ptr && sz * cnt > 0) {
        std::string s(static_cast<const char*>(ptr), std::min<size_t>(sz * cnt, 1024));
        LOGE("[guest %s] %s", f == stderr ? "stderr" : "stdout", s.c_str());
        t.ret_u32(cnt);
        return;
    }
    uint32_t r = f ? static_cast<uint32_t>(std::fwrite(ptr, sz, cnt, f)) : 0;
    if (f) sync_guest_file(va, f);
    t.ret_u32(r);
}
void hle_fseek(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    FILE* f = guest_to_file(va);
    int r = f ? std::fseek(f, static_cast<int32_t>(t.get_reg(1)), static_cast<int>(t.get_reg(2))) : -1;
    if (r < 0) set_guest_errno(t, f ? errno : EBADF);
    if (f) sync_guest_file(va, f);
    t.ret_s32(r);
}
void hle_fseeko(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    FILE* f = guest_to_file(va);
    int r = f ? std::fseek(f, static_cast<int32_t>(t.get_reg(1)), static_cast<int>(t.get_reg(2))) : -1;
    if (r < 0) set_guest_errno(t, f ? errno : EBADF);
    if (f) sync_guest_file(va, f);
    t.ret_s32(r);
}
void hle_ftell(GuestThread& t) {
    FILE* f = guest_to_file(t.get_reg(0));
    long r = f ? std::ftell(f) : -1;
    if (r < 0) set_guest_errno(t, f ? errno : EBADF);
    t.ret_s32(static_cast<int32_t>(r));
}
void hle_ftello(GuestThread& t) {
    FILE* f = guest_to_file(t.get_reg(0));
    long r = f ? std::ftell(f) : -1;
    if (r < 0) set_guest_errno(t, f ? errno : EBADF);
    t.ret_s32(static_cast<int32_t>(r));
}
void hle_fflush(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    FILE* f = va ? guest_to_file(va) : nullptr;
    int r = std::fflush(f);
    if (r != 0) set_guest_errno(t, errno);
    if (f) sync_guest_file(va, f);
    t.ret_s32(r);
}
void hle_feof(GuestThread& t) { FILE* f = guest_to_file(t.get_reg(0)); t.ret_s32(f ? std::feof(f) : 1); }
void hle_ferror(GuestThread& t) { FILE* f = guest_to_file(t.get_reg(0)); t.ret_s32(f ? std::ferror(f) : 1); }
void hle_fileno(GuestThread& t) {
    FILE* f = guest_to_file(t.get_reg(0));
    int r = f ? fileno(f) : -1;
    if (r < 0) set_guest_errno(t, EBADF);
    t.ret_s32(r);
}
void hle_clearerr(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    FILE* f = guest_to_file(va);
    if (f) { std::clearerr(f); sync_guest_file(va, f); }
}
void hle_fgets(GuestThread& t) {
    uint32_t va = t.get_reg(2);
    FILE* f = guest_to_file(va);
    char* r = f ? std::fgets(guest_str_mut(t.get_reg(0)), static_cast<int>(t.get_reg(1)), f) : nullptr;
    if (!r && f && std::ferror(f)) set_guest_errno(t, errno);
    if (f) sync_guest_file(va, f);
    t.ret_u32(r ? t.get_reg(0) : 0);
}
void hle_fputc(GuestThread& t) {
    uint32_t va = t.get_reg(1);
    FILE* f = guest_to_file(va);
    int r = f ? std::fputc(static_cast<int>(t.get_reg(0)), f) : EOF;
    if (f) sync_guest_file(va, f);
    t.ret_s32(r);
}
void hle_fputs(GuestThread& t) {
    uint32_t va = t.get_reg(1);
    FILE* f = guest_to_file(va);
    const char* s = guest_str(t.get_reg(0));
    if (f == stderr || f == stdout) { LOGE("[guest %s] %s", f == stderr ? "stderr" : "stdout", s ? s : ""); t.ret_s32(0); return; }
    int r = f ? std::fputs(s, f) : EOF;
    if (f) sync_guest_file(va, f);
    t.ret_s32(r);
}
void hle_getc(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    FILE* f = guest_to_file(va);
    int r = f ? std::fgetc(f) : EOF;
    if (f) sync_guest_file(va, f);
    t.ret_s32(r);
}
void hle_putc(GuestThread& t) {
    uint32_t va = t.get_reg(1);
    FILE* f = guest_to_file(va);
    int r = f ? std::fputc(static_cast<int>(t.get_reg(0)), f) : EOF;
    if (f) sync_guest_file(va, f);
    t.ret_s32(r);
}
void hle_putchar(GuestThread& t) { t.ret_s32(std::putchar(static_cast<int>(t.get_reg(0)))); }
void hle_puts(GuestThread& t) { LOGI("[guest] %s", guest_str(t.get_reg(0))); t.ret_s32(0); }
void hle_ungetc(GuestThread& t) {
    uint32_t va = t.get_reg(1);
    FILE* f = guest_to_file(va);
    int r = f ? std::ungetc(static_cast<int>(t.get_reg(0)), f) : EOF;
    if (f) sync_guest_file(va, f);
    t.ret_s32(r);
}
void hle_getwc(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    FILE* f = guest_to_file(va);
    wint_t r = f ? std::fgetwc(f) : WEOF;
    if (f) sync_guest_file(va, f);
    t.ret_u32(static_cast<uint32_t>(r));
}
void hle_putwc(GuestThread& t) {
    uint32_t va = t.get_reg(1);
    FILE* f = guest_to_file(va);
    wint_t r = f ? std::fputwc(t.get_reg(0), f) : WEOF;
    if (f) sync_guest_file(va, f);
    t.ret_u32(static_cast<uint32_t>(r));
}
void hle_ungetwc(GuestThread& t) {
    uint32_t va = t.get_reg(1);
    FILE* f = guest_to_file(va);
    wint_t r = f ? std::ungetwc(t.get_reg(0), f) : WEOF;
    if (f) sync_guest_file(va, f);
    t.ret_u32(static_cast<uint32_t>(r));
}
void hle_setvbuf(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    FILE* f = guest_to_file(va);
    int r = f ? std::setvbuf(f, guest_str_mut(t.get_reg(1)), static_cast<int>(t.get_reg(2)), t.get_reg(3)) : -1;
    if (f) sync_guest_file(va, f);
    t.ret_s32(r);
}
void hle_swbuf(GuestThread& t) {
    uint32_t va = t.get_reg(1);
    FILE* f = guest_to_file(va);
    int r = f ? std::fputc(static_cast<int>(t.get_reg(0)), f) : EOF;
    if (f) sync_guest_file(va, f);
    t.ret_s32(r);
}
void hle_perror(GuestThread& t) { LOGE("perror: %s: %s", guest_str(t.get_reg(0)), std::strerror(t.guest_errno_ref())); }

// ---------- File / FD / Dir / Stat ----------
void hle_open(GuestThread& t) {
    const char* path = guest_str(t.get_reg(0));
    int flags = static_cast<int>(t.get_reg(1));
    if (path && std::strcmp(path, "/proc/cpuinfo") == 0 && (flags & O_ACCMODE) == O_RDONLY) {
        int fd = open_synthetic_cpuinfo_fd();
        if (fd < 0) set_guest_errno(t, errno);
        t.ret_s32(fd);
        return;
    }
    int r = open(path, flags, static_cast<mode_t>(t.get_reg(2)));
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_close(GuestThread& t) { int r = close(static_cast<int>(t.get_reg(0))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_read(GuestThread& t) {
    ssize_t r = read(static_cast<int>(t.get_reg(0)), guest_to_host(t.get_reg(1)), t.get_reg(2));
    if (r < 0) set_guest_errno(t, errno);
    if (t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
    t.ret_s32(static_cast<int32_t>(r));
}
void hle_write(GuestThread& t) { ssize_t r = write(static_cast<int>(t.get_reg(0)), guest_to_host_const(t.get_reg(1)), t.get_reg(2)); if (r < 0) set_guest_errno(t, errno); t.ret_s32(static_cast<int32_t>(r)); }
void hle_writev(GuestThread& t) {
    int fd = static_cast<int>(t.get_reg(0));
    uint32_t iov_va = t.get_reg(1);
    int iovcnt = static_cast<int>(t.get_reg(2));
    if (iovcnt <= 0 || iovcnt > 1024) { t.ret_s32(-1); return; }
    std::vector<iovec> hiov(iovcnt);
    for (int i = 0; i < iovcnt; ++i) {
        uint32_t base = guest_read<uint32_t>(iov_va + i * 8);
        uint32_t len = guest_read<uint32_t>(iov_va + i * 8 + 4);
        hiov[i] = {guest_to_host(base), len};
    }
    ssize_t r = writev(fd, hiov.data(), iovcnt);
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(static_cast<int32_t>(r));
}
void hle_pread(GuestThread& t) {
    ssize_t r = pread(static_cast<int>(t.get_reg(0)), guest_to_host(t.get_reg(1)), t.get_reg(2), static_cast<off_t>(static_cast<int32_t>(t.get_reg(3))));
    if (r < 0) set_guest_errno(t, errno);
    if (t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
    t.ret_s32(static_cast<int32_t>(r));
}
void hle_lseek(GuestThread& t) { off_t r = lseek(static_cast<int>(t.get_reg(0)), static_cast<int32_t>(t.get_reg(1)), static_cast<int>(t.get_reg(2))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(static_cast<int32_t>(r)); }
void hle_fcntl(GuestThread& t) {
    int fd = static_cast<int>(t.get_reg(0));
    int cmd = static_cast<int>(t.get_reg(1));
    uint32_t arg = t.get_reg(2);
    if (cmd == F_GETLK || cmd == F_SETLK || cmd == F_SETLKW) {
        struct BionicFlock32 {
            int16_t l_type; int16_t l_whence; int32_t l_start; int32_t l_len; int32_t l_pid;
        };
        if (!arg) { set_guest_errno(t, EFAULT); t.ret_s32(-1); return; }
        BionicFlock32 gf = guest_read<BionicFlock32>(arg);
        struct flock hf{};
        hf.l_type = gf.l_type; hf.l_whence = gf.l_whence;
        hf.l_start = gf.l_start; hf.l_len = gf.l_len; hf.l_pid = gf.l_pid;
        int r = fcntl(fd, cmd, &hf);
        if (r < 0) set_guest_errno(t, errno);
        else if (cmd == F_GETLK) {
            gf.l_type = hf.l_type; gf.l_whence = hf.l_whence;
            gf.l_start = static_cast<int32_t>(hf.l_start);
            gf.l_len = static_cast<int32_t>(hf.l_len);
            gf.l_pid = hf.l_pid;
            guest_write(arg, gf);
        }
        t.ret_s32(r);
        return;
    }
    if (cmd == 12 /* F_GETLK64 */ || cmd == 13 /* F_SETLK64 */ || cmd == 14 /* F_SETLKW64 */) {
        struct BionicFlock64 {
            int16_t l_type; int16_t l_whence; int32_t _pad; int64_t l_start; int64_t l_len; int32_t l_pid;
        };
        if (!arg) { set_guest_errno(t, EFAULT); t.ret_s32(-1); return; }
        BionicFlock64 gf = guest_read<BionicFlock64>(arg);
        struct flock hf{};
        hf.l_type = gf.l_type; hf.l_whence = gf.l_whence;
        hf.l_start = static_cast<off_t>(gf.l_start);
        hf.l_len = static_cast<off_t>(gf.l_len);
        hf.l_pid = gf.l_pid;
        int hcmd = (cmd == 12) ? F_GETLK : (cmd == 13 ? F_SETLK : F_SETLKW);
        int r = fcntl(fd, hcmd, &hf);
        if (r < 0) set_guest_errno(t, errno);
        else if (cmd == 12) {
            gf.l_type = hf.l_type; gf.l_whence = hf.l_whence;
            gf.l_start = hf.l_start; gf.l_len = hf.l_len; gf.l_pid = hf.l_pid;
            guest_write(arg, gf);
        }
        t.ret_s32(r);
        return;
    }
    int r = fcntl(fd, cmd, static_cast<int>(arg));
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_ioctl(GuestThread& t) { int r = ioctl(static_cast<int>(t.get_reg(0)), static_cast<unsigned long>(t.get_reg(1)), guest_to_host(t.get_reg(2))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_fsync(GuestThread& t) { int r = fsync(static_cast<int>(t.get_reg(0))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_ftruncate(GuestThread& t) { int r = ftruncate(static_cast<int>(t.get_reg(0)), static_cast<int32_t>(t.get_reg(1))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_access(GuestThread& t) { int r = access(guest_str(t.get_reg(0)), static_cast<int>(t.get_reg(1))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_chmod(GuestThread& t) { int r = chmod(guest_str(t.get_reg(0)), static_cast<mode_t>(t.get_reg(1))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_fchmod(GuestThread& t) { int r = fchmod(static_cast<int>(t.get_reg(0)), static_cast<mode_t>(t.get_reg(1))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_fchown(GuestThread& t) { int r = fchown(static_cast<int>(t.get_reg(0)), static_cast<uid_t>(t.get_reg(1)), static_cast<gid_t>(t.get_reg(2))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_unlink(GuestThread& t) { int r = unlink(guest_str(t.get_reg(0))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_remove(GuestThread& t) { int r = std::remove(guest_str(t.get_reg(0))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_rename(GuestThread& t) { int r = std::rename(guest_str(t.get_reg(0)), guest_str(t.get_reg(1))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_mkdir(GuestThread& t) { int r = mkdir(guest_str(t.get_reg(0)), static_cast<mode_t>(t.get_reg(1))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_rmdir(GuestThread& t) { int r = rmdir(guest_str(t.get_reg(0))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_chdir(GuestThread& t) { int r = chdir(guest_str(t.get_reg(0))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_getcwd(GuestThread& t) { char* r = getcwd(guest_str_mut(t.get_reg(0)), t.get_reg(1)); if (!r) set_guest_errno(t, errno); t.ret_u32(r ? t.get_reg(0) : 0); }
void hle_umask(GuestThread& t) { t.ret_u32(umask(static_cast<mode_t>(t.get_reg(0)))); }
void hle_utimes(GuestThread& t) {
    struct timeval tv[2]{};
    if (t.get_reg(1)) {
        BionicTimeval32 g0 = guest_read<BionicTimeval32>(t.get_reg(1));
        BionicTimeval32 g1 = guest_read<BionicTimeval32>(t.get_reg(1) + 8);
        tv[0] = {g0.tv_sec, g0.tv_usec}; tv[1] = {g1.tv_sec, g1.tv_usec};
    }
    int r = utimes(guest_str(t.get_reg(0)), t.get_reg(1) ? tv : nullptr);
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_pipe(GuestThread& t) { int r = pipe(static_cast<int*>(guest_to_host(t.get_reg(0)))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_poll(GuestThread& t) {
    int r = poll(static_cast<struct pollfd*>(guest_to_host(t.get_reg(0))), t.get_reg(1), static_cast<int>(t.get_reg(2)));
    if (r < 0) {
        int err = errno;
        if (err == EINTR || t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
        set_guest_errno(t, err);
    } else if (t.has_pending_unmasked_signals()) {
        t.deliver_pending_signals(0, false);
    }
    t.ret_s32(r);
}
void hle_select(GuestThread& t) {
    struct timeval tv{};
    if (guest_read<uint32_t>(t.get_sp())) {
        BionicTimeval32 g = guest_read<BionicTimeval32>(guest_read<uint32_t>(t.get_sp()));
        tv = {g.tv_sec, g.tv_usec};
    }
    int r = select(static_cast<int>(t.get_reg(0)),
                   static_cast<fd_set*>(guest_to_host(t.get_reg(1))),
                   static_cast<fd_set*>(guest_to_host(t.get_reg(2))),
                   static_cast<fd_set*>(guest_to_host(t.get_reg(3))),
                   guest_read<uint32_t>(t.get_sp()) ? &tv : nullptr);
    if (r < 0) {
        int err = errno;
        if (err == EINTR || t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
        set_guest_errno(t, err);
    } else if (t.has_pending_unmasked_signals()) {
        t.deliver_pending_signals(0, false);
    }
    t.ret_s32(r);
}
void hle_epoll_create(GuestThread& t) { int r = epoll_create(static_cast<int>(t.get_reg(0))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_epoll_ctl(GuestThread& t) { int r = epoll_ctl(static_cast<int>(t.get_reg(0)), static_cast<int>(t.get_reg(1)), static_cast<int>(t.get_reg(2)), static_cast<struct epoll_event*>(guest_to_host(t.get_reg(3)))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_epoll_wait(GuestThread& t) { int r = epoll_wait(static_cast<int>(t.get_reg(0)), static_cast<struct epoll_event*>(guest_to_host(t.get_reg(1))), static_cast<int>(t.get_reg(2)), static_cast<int>(t.get_reg(3))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }

void hle_stat(GuestThread& t) {
    struct stat st{};
    int r = stat(guest_str(t.get_reg(0)), &st);
    if (r == 0) fill_stat32(t.get_reg(1), st);
    else set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_fstat(GuestThread& t) {
    struct stat st{};
    int r = fstat(static_cast<int>(t.get_reg(0)), &st);
    if (r == 0) fill_stat32(t.get_reg(1), st);
    else set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_statfs(GuestThread& t) {
    struct statfs sf{};
    int r = statfs(guest_str(t.get_reg(0)), &sf);
    if (r == 0 && t.get_reg(1)) {
        BionicStatfs32 g{};
        g.f_type = static_cast<uint32_t>(sf.f_type);
        g.f_bsize = static_cast<uint32_t>(sf.f_bsize);
        g.f_blocks = sf.f_blocks; g.f_bfree = sf.f_bfree; g.f_bavail = sf.f_bavail;
        g.f_files = sf.f_files; g.f_ffree = sf.f_ffree;
        g.f_namelen = static_cast<uint32_t>(sf.f_namelen);
        g.f_frsize = static_cast<uint32_t>(sf.f_frsize);
        g.f_flags = static_cast<uint32_t>(sf.f_flags);
        guest_write(t.get_reg(1), g);
    } else if (r < 0) {
        set_guest_errno(t, errno);
    }
    t.ret_s32(r);
}

std::mutex g_dir_mutex;
struct GuestDir { DIR* dir; uint32_t dirent_va; };
std::unordered_map<uint32_t, GuestDir> g_dir_map;

void hle_opendir(GuestThread& t) {
    DIR* d = opendir(guest_str(t.get_reg(0)));
    if (!d) { set_guest_errno(t, errno); t.ret_u32(0); return; }
    uint32_t h = guest_malloc(16);
    uint32_t de = guest_malloc(sizeof(BionicDirent32));
    { std::lock_guard<std::mutex> lock(g_dir_mutex); g_dir_map[h] = {d, de}; }
    t.ret_u32(h);
}
void hle_readdir(GuestThread& t) {
    DIR* d = nullptr; uint32_t de_va = 0;
    {
        std::lock_guard<std::mutex> lock(g_dir_mutex);
        auto it = g_dir_map.find(t.get_reg(0));
        if (it != g_dir_map.end()) { d = it->second.dir; de_va = it->second.dirent_va; }
    }
    if (!d) { t.ret_u32(0); return; }
    struct dirent* e = readdir(d);
    if (!e) { t.ret_u32(0); return; }
    BionicDirent32 g{};
    g.d_ino = e->d_ino; g.d_off = e->d_off; g.d_reclen = sizeof(BionicDirent32); g.d_type = e->d_type;
    std::strncpy(g.d_name, e->d_name, sizeof(g.d_name) - 1);
    guest_write(de_va, g);
    t.ret_u32(de_va);
}
void hle_closedir(GuestThread& t) {
    uint32_t h = t.get_reg(0);
    DIR* d = nullptr; uint32_t de_va = 0;
    {
        std::lock_guard<std::mutex> lock(g_dir_mutex);
        auto it = g_dir_map.find(h);
        if (it != g_dir_map.end()) { d = it->second.dir; de_va = it->second.dirent_va; g_dir_map.erase(it); }
    }
    int r = d ? closedir(d) : -1;
    if (r < 0) set_guest_errno(t, d ? errno : EBADF);
    if (de_va) guest_free(de_va);
    if (h) guest_free(h);
    t.ret_s32(r);
}
void hle_mkstemp(GuestThread& t) {
    int r = mkstemp(guest_str_mut(t.get_reg(0)));
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}

// ---------- Time / Env / Proc ----------
void hle_time(GuestThread& t) {
    time_t r = std::time(nullptr);
    if (t.get_reg(0)) guest_write<int32_t>(t.get_reg(0), static_cast<int32_t>(r));
    t.ret_s32(static_cast<int32_t>(r));
}
void hle_gettimeofday(GuestThread& t) {
    struct timeval tv{};
    int r = gettimeofday(&tv, nullptr);
    if (r == 0 && t.get_reg(0)) {
        BionicTimeval32 g{static_cast<int32_t>(tv.tv_sec), static_cast<int32_t>(tv.tv_usec)};
        guest_write(t.get_reg(0), g);
    }
    t.ret_s32(r);
}
void hle_clock(GuestThread& t) { t.ret_s32(static_cast<int32_t>(std::clock())); }
void hle_clock_gettime(GuestThread& t) {
    struct timespec ts{};
    int r = clock_gettime(static_cast<clockid_t>(t.get_reg(0)), &ts);
    if (r == 0 && t.get_reg(1)) {
        BionicTimespec32 g{static_cast<int32_t>(ts.tv_sec), static_cast<int32_t>(ts.tv_nsec)};
        guest_write(t.get_reg(1), g);
    }
    t.ret_s32(r);
}
void hle_difftime(GuestThread& t) {
    t.ret_f64(std::difftime(static_cast<time_t>(static_cast<int32_t>(t.get_reg(0))),
                            static_cast<time_t>(static_cast<int32_t>(t.get_reg(1)))));
}
void hle_mktime(GuestThread& t) {
    struct tm ht; tm_guest_to_host(t.get_reg(0), ht);
    time_t r = std::mktime(&ht);
    tm_host_to_guest(t.get_reg(0), ht);
    t.ret_s32(static_cast<int32_t>(r));
}
void hle_gmtime(GuestThread& t) {
    static thread_local uint32_t tm_va = 0;
    if (!tm_va) tm_va = guest_malloc(sizeof(BionicTm32));
    time_t tt = static_cast<time_t>(guest_read<int32_t>(t.get_reg(0)));
    struct tm ht{};
    if (gmtime_r(&tt, &ht)) { tm_host_to_guest(tm_va, ht); t.ret_u32(tm_va); }
    else t.ret_u32(0);
}
void hle_gmtime_r(GuestThread& t) {
    time_t tt = static_cast<time_t>(guest_read<int32_t>(t.get_reg(0)));
    struct tm ht{};
    if (gmtime_r(&tt, &ht)) { tm_host_to_guest(t.get_reg(1), ht); t.ret_u32(t.get_reg(1)); }
    else t.ret_u32(0);
}
void hle_localtime(GuestThread& t) {
    static thread_local uint32_t tm_va = 0;
    if (!tm_va) tm_va = guest_malloc(sizeof(BionicTm32));
    time_t tt = static_cast<time_t>(guest_read<int32_t>(t.get_reg(0)));
    struct tm ht{};
    if (localtime_r(&tt, &ht)) { tm_host_to_guest(tm_va, ht); t.ret_u32(tm_va); }
    else t.ret_u32(0);
}
void hle_localtime_r(GuestThread& t) {
    time_t tt = static_cast<time_t>(guest_read<int32_t>(t.get_reg(0)));
    struct tm ht{};
    if (localtime_r(&tt, &ht)) { tm_host_to_guest(t.get_reg(1), ht); t.ret_u32(t.get_reg(1)); }
    else t.ret_u32(0);
}
void hle_asctime(GuestThread& t) {
    static thread_local uint32_t buf_va = 0;
    if (!buf_va) buf_va = guest_malloc(64);
    struct tm ht; tm_guest_to_host(t.get_reg(0), ht);
    const char* s = std::asctime(&ht);
    if (s) { std::strncpy(guest_str_mut(buf_va), s, 63); t.ret_u32(buf_va); }
    else t.ret_u32(0);
}
void hle_strftime(GuestThread& t) {
    struct tm ht; tm_guest_to_host(t.get_reg(3), ht);
    t.ret_u32(static_cast<uint32_t>(std::strftime(guest_str_mut(t.get_reg(0)), t.get_reg(1), guest_str(t.get_reg(2)), &ht)));
}
void hle_strptime(GuestThread& t) {
    struct tm ht{};
    const char* s = guest_str(t.get_reg(0));
    char* res = strptime(s, guest_str(t.get_reg(1)), &ht);
    if (res) { tm_host_to_guest(t.get_reg(2), ht); t.ret_u32(t.get_reg(0) + static_cast<uint32_t>(res - s)); }
    else t.ret_u32(0);
}
void hle_tzset(GuestThread&) { tzset(); }
void hle_times(GuestThread& t) {
    struct tms ht{};
    clock_t r = times(&ht);
    if (t.get_reg(0)) {
        int32_t g[4] = {static_cast<int32_t>(ht.tms_utime), static_cast<int32_t>(ht.tms_stime),
                        static_cast<int32_t>(ht.tms_cutime), static_cast<int32_t>(ht.tms_cstime)};
        std::memcpy(guest_to_host(t.get_reg(0)), g, 16);
    }
    t.ret_s32(static_cast<int32_t>(r));
}
void hle_nanosleep(GuestThread& t) {
    BionicTimespec32 req = guest_read<BionicTimespec32>(t.get_reg(0));
    struct timespec hreq{req.tv_sec, req.tv_nsec}, hrem{};
    int r = nanosleep(&hreq, t.get_reg(1) ? &hrem : nullptr);
    if (r < 0) {
        int err = errno;
        if (err == EINTR || t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
        set_guest_errno(t, err);
    } else if (t.has_pending_unmasked_signals()) {
        t.deliver_pending_signals(0, false);
    }
    if (t.get_reg(1)) {
        BionicTimespec32 grem{static_cast<int32_t>(hrem.tv_sec), static_cast<int32_t>(hrem.tv_nsec)};
        guest_write(t.get_reg(1), grem);
    }
    t.ret_s32(r);
}
void hle_usleep(GuestThread& t) {
    int r = usleep(t.get_reg(0));
    if (r < 0) {
        int err = errno;
        if (err == EINTR || t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
        set_guest_errno(t, err);
    } else if (t.has_pending_unmasked_signals()) {
        t.deliver_pending_signals(0, false);
    }
    t.ret_s32(r);
}
void hle_sleep(GuestThread& t) {
    unsigned int r = sleep(t.get_reg(0));
    if (t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
    t.ret_u32(r);
}

void hle_getenv(GuestThread& t) {
    const char* v = std::getenv(guest_str(t.get_reg(0)));
    t.ret_u32(v ? guest_intern_string(v) : 0);
}
void hle_setenv(GuestThread& t) { t.ret_s32(setenv(guest_str(t.get_reg(0)), guest_str(t.get_reg(1)), static_cast<int>(t.get_reg(2)))); }
void hle_unsetenv(GuestThread& t) { t.ret_s32(unsetenv(guest_str(t.get_reg(0)))); }
void hle_setlocale(GuestThread& t) {
    const char* r = std::setlocale(static_cast<int>(t.get_reg(0)), guest_str(t.get_reg(1)));
    t.ret_u32(r ? guest_intern_string(r) : 0);
}
void hle_getpid(GuestThread& t) { t.ret_s32(getpid()); }
void hle_gettid(GuestThread& t) { t.ret_s32(gettid()); }
void hle_getuid(GuestThread& t) { t.ret_u32(getuid()); }
void hle_geteuid(GuestThread& t) { t.ret_u32(geteuid()); }
void hle_getgid(GuestThread& t) { t.ret_u32(getgid()); }
void hle_getegid(GuestThread& t) { t.ret_u32(getegid()); }
void hle_getpwuid(GuestThread& t) {
    static uint32_t pw_va = 0;
    if (!pw_va) {
        struct BionicPasswd32 {
            uint32_t pw_name, pw_passwd, pw_uid, pw_gid, pw_dir, pw_shell;
        };
        pw_va = guest_alloc_hle_data(sizeof(BionicPasswd32), 4);
        BionicPasswd32 pw{
            guest_intern_string("u0_a0"),
            guest_intern_string("*"),
            getuid(),
            getgid(),
            guest_intern_string("/sdcard"),
            guest_intern_string("/system/bin/sh")
        };
        guest_write(pw_va, pw);
    }
    t.ret_u32(pw_va);
}
void hle_sysconf(GuestThread& t) { t.ret_s32(static_cast<int32_t>(sysconf(static_cast<int>(t.get_reg(0))))); }
void hle_syslog(GuestThread&) {}

// ---------- Network / Sockets ----------
void hle_socket(GuestThread& t) { int r = socket(static_cast<int>(t.get_reg(0)), static_cast<int>(t.get_reg(1)), static_cast<int>(t.get_reg(2))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_bind(GuestThread& t) { int r = bind(static_cast<int>(t.get_reg(0)), static_cast<const struct sockaddr*>(guest_to_host_const(t.get_reg(1))), t.get_reg(2)); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_listen(GuestThread& t) { int r = listen(static_cast<int>(t.get_reg(0)), static_cast<int>(t.get_reg(1))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_accept(GuestThread& t) {
    socklen_t len = t.get_reg(2) ? guest_read<socklen_t>(t.get_reg(2)) : 0;
    int r = accept(static_cast<int>(t.get_reg(0)), static_cast<struct sockaddr*>(guest_to_host(t.get_reg(1))), t.get_reg(2) ? &len : nullptr);
    if (t.get_reg(2)) guest_write(t.get_reg(2), len);
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_connect(GuestThread& t) { int r = connect(static_cast<int>(t.get_reg(0)), static_cast<const struct sockaddr*>(guest_to_host_const(t.get_reg(1))), t.get_reg(2)); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_shutdown(GuestThread& t) { int r = shutdown(static_cast<int>(t.get_reg(0)), static_cast<int>(t.get_reg(1))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_send(GuestThread& t) { ssize_t r = send(static_cast<int>(t.get_reg(0)), guest_to_host_const(t.get_reg(1)), t.get_reg(2), static_cast<int>(t.get_reg(3))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(static_cast<int32_t>(r)); }
void hle_sendto(GuestThread& t) {
    ssize_t r = sendto(static_cast<int>(t.get_reg(0)), guest_to_host_const(t.get_reg(1)), t.get_reg(2),
                       static_cast<int>(t.get_reg(3)),
                       static_cast<const struct sockaddr*>(guest_to_host_const(guest_read<uint32_t>(t.get_sp()))),
                       guest_read<socklen_t>(t.get_sp() + 4));
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(static_cast<int32_t>(r));
}
void hle_sendmsg(GuestThread& t) { t.ret_s32(-1); }
void hle_sendfile(GuestThread& t) {
    off_t off = t.get_reg(2) ? guest_read<int32_t>(t.get_reg(2)) : 0;
    ssize_t r = sendfile(static_cast<int>(t.get_reg(0)), static_cast<int>(t.get_reg(1)), t.get_reg(2) ? &off : nullptr, t.get_reg(3));
    if (r < 0) set_guest_errno(t, errno);
    if (t.get_reg(2)) guest_write<int32_t>(t.get_reg(2), static_cast<int32_t>(off));
    t.ret_s32(static_cast<int32_t>(r));
}
void hle_recv(GuestThread& t) { ssize_t r = recv(static_cast<int>(t.get_reg(0)), guest_to_host(t.get_reg(1)), t.get_reg(2), static_cast<int>(t.get_reg(3))); if (r < 0) set_guest_errno(t, errno); t.ret_s32(static_cast<int32_t>(r)); }
void hle_recvfrom(GuestThread& t) {
    uint32_t addr_va = guest_read<uint32_t>(t.get_sp());
    uint32_t len_va = guest_read<uint32_t>(t.get_sp() + 4);
    socklen_t len = len_va ? guest_read<socklen_t>(len_va) : 0;
    ssize_t r = recvfrom(static_cast<int>(t.get_reg(0)), guest_to_host(t.get_reg(1)), t.get_reg(2),
                         static_cast<int>(t.get_reg(3)), static_cast<struct sockaddr*>(guest_to_host(addr_va)), len_va ? &len : nullptr);
    if (len_va) guest_write(len_va, len);
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(static_cast<int32_t>(r));
}
void hle_recvmsg(GuestThread& t) { t.ret_s32(-1); }
void hle_getsockopt(GuestThread& t) {
    uint32_t len_va = guest_read<uint32_t>(t.get_sp());
    socklen_t len = len_va ? guest_read<socklen_t>(len_va) : 0;
    int r = getsockopt(static_cast<int>(t.get_reg(0)), static_cast<int>(t.get_reg(1)), static_cast<int>(t.get_reg(2)),
                       guest_to_host(t.get_reg(3)), len_va ? &len : nullptr);
    if (r < 0) set_guest_errno(t, errno);
    if (len_va) guest_write(len_va, len);
    t.ret_s32(r);
}
void hle_setsockopt(GuestThread& t) {
    int r = setsockopt(static_cast<int>(t.get_reg(0)), static_cast<int>(t.get_reg(1)), static_cast<int>(t.get_reg(2)),
                       guest_to_host_const(t.get_reg(3)), guest_read<socklen_t>(t.get_sp()));
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_getsockname(GuestThread& t) {
    socklen_t len = t.get_reg(2) ? guest_read<socklen_t>(t.get_reg(2)) : 0;
    int r = getsockname(static_cast<int>(t.get_reg(0)), static_cast<struct sockaddr*>(guest_to_host(t.get_reg(1))), t.get_reg(2) ? &len : nullptr);
    if (r < 0) set_guest_errno(t, errno);
    if (t.get_reg(2)) guest_write(t.get_reg(2), len);
    t.ret_s32(r);
}
void hle_getpeername(GuestThread& t) {
    socklen_t len = t.get_reg(2) ? guest_read<socklen_t>(t.get_reg(2)) : 0;
    int r = getpeername(static_cast<int>(t.get_reg(0)), static_cast<struct sockaddr*>(guest_to_host(t.get_reg(1))), t.get_reg(2) ? &len : nullptr);
    if (r < 0) set_guest_errno(t, errno);
    if (t.get_reg(2)) guest_write(t.get_reg(2), len);
    t.ret_s32(r);
}
void hle_getaddrinfo(GuestThread& t) {
    const char* node = guest_str(t.get_reg(0));
    const char* service = guest_str(t.get_reg(1));
    struct addrinfo hints{};
    if (t.get_reg(2)) {
        BionicAddrinfo32 gh = guest_read<BionicAddrinfo32>(t.get_reg(2));
        hints.ai_flags = gh.ai_flags; hints.ai_family = gh.ai_family;
        hints.ai_socktype = gh.ai_socktype; hints.ai_protocol = gh.ai_protocol;
    }
    struct addrinfo* res = nullptr;
    int r = getaddrinfo(node, service, t.get_reg(2) ? &hints : nullptr, &res);
    if (r == 0 && res) {
        uint32_t head = 0, prev = 0;
        for (struct addrinfo* cur = res; cur; cur = cur->ai_next) {
            uint32_t ga = guest_malloc(sizeof(BionicAddrinfo32));
            uint32_t sa = cur->ai_addr ? guest_malloc(static_cast<uint32_t>(cur->ai_addrlen)) : 0;
            if (sa) std::memcpy(guest_to_host(sa), cur->ai_addr, cur->ai_addrlen);
            BionicAddrinfo32 g{cur->ai_flags, cur->ai_family, cur->ai_socktype, cur->ai_protocol,
                               static_cast<uint32_t>(cur->ai_addrlen),
                               cur->ai_canonname ? guest_strdup(cur->ai_canonname) : 0, sa, 0};
            guest_write(ga, g);
            if (!head) head = ga;
            if (prev) guest_write<uint32_t>(prev + offsetof(BionicAddrinfo32, ai_next), ga);
            prev = ga;
        }
        guest_write<uint32_t>(t.get_reg(3), head);
        freeaddrinfo(res);
    }
    t.ret_s32(r);
}
void hle_freeaddrinfo(GuestThread& t) {
    uint32_t cur = t.get_reg(0);
    while (cur) {
        BionicAddrinfo32 g = guest_read<BionicAddrinfo32>(cur);
        if (g.ai_canonname) guest_free(g.ai_canonname);
        if (g.ai_addr) guest_free(g.ai_addr);
        guest_free(cur);
        cur = g.ai_next;
    }
}
void hle_gethostbyname(GuestThread& t) { t.ret_u32(0); } // fallback to getaddrinfo if used
void hle_gethostname(GuestThread& t) { int r = gethostname(guest_str_mut(t.get_reg(0)), t.get_reg(1)); if (r < 0) set_guest_errno(t, errno); t.ret_s32(r); }
void hle_inet_addr(GuestThread& t) { t.ret_u32(inet_addr(guest_str(t.get_reg(0)))); }
void hle_inet_ntoa(GuestThread& t) {
    struct in_addr in{t.get_reg(0)};
    t.ret_u32(guest_intern_string(inet_ntoa(in)));
}

// ---------- Math ----------
static inline float u2f(uint32_t u) { float f; std::memcpy(&f, &u, 4); return f; }
static inline double u2d(uint32_t lo, uint32_t hi) { uint64_t u = lo | (uint64_t(hi) << 32); double d; std::memcpy(&d, &u, 8); return d; }

#define MATH_F1(fn) void hle_##fn(GuestThread& t) { t.ret_f32(std::fn(u2f(t.get_reg(0)))); }
#define MATH_F2(fn) void hle_##fn(GuestThread& t) { t.ret_f32(std::fn(u2f(t.get_reg(0)), u2f(t.get_reg(1)))); }
#define MATH_D1(fn) void hle_##fn(GuestThread& t) { t.ret_f64(std::fn(u2d(t.get_reg(0), t.get_reg(1)))); }
#define MATH_D2(fn) void hle_##fn(GuestThread& t) { t.ret_f64(std::fn(u2d(t.get_reg(0), t.get_reg(1)), u2d(t.get_reg(2), t.get_reg(3)))); }

MATH_D1(acos) MATH_F1(acosf) MATH_D1(asin) MATH_F1(asinf) MATH_D1(atan) MATH_F1(atanf)
MATH_D2(atan2) MATH_F2(atan2f) MATH_D1(ceil) MATH_F1(ceilf)
MATH_D1(cos) MATH_F1(cosf) MATH_D1(cosh) MATH_F1(coshf) MATH_D1(exp) MATH_F1(expf)
MATH_D1(exp2) MATH_F1(exp2f) MATH_F1(fabsf)
MATH_D1(floor) MATH_F1(floorf) MATH_D2(fmod) MATH_F2(fmodf)
MATH_D1(log) MATH_D1(log2) MATH_F1(log2f) MATH_D1(log10) MATH_F1(log10f) MATH_F1(logf)
MATH_D2(pow) MATH_F2(powf) MATH_D1(rint) MATH_F1(rintf) MATH_D1(round) MATH_F1(roundf)
MATH_D1(sin) MATH_F1(sinf) MATH_D1(sinh) MATH_F1(sinhf)
MATH_D1(sqrt) MATH_F1(sqrtf) MATH_D1(tan) MATH_F1(tanf) MATH_D1(tanh) MATH_F1(tanhf)
MATH_D1(trunc) MATH_F1(truncf) MATH_D2(hypot) MATH_F2(hypotf) MATH_D1(cbrt) MATH_F1(cbrtf)
void hle_ldexp(GuestThread& t) { t.ret_f64(std::ldexp(u2d(t.get_reg(0), t.get_reg(1)), static_cast<int>(t.get_reg(2)))); }
void hle_ldexpf(GuestThread& t) { t.ret_f32(std::ldexp(u2f(t.get_reg(0)), static_cast<int>(t.get_reg(1)))); }
void hle_frexp(GuestThread& t) {
    int exp = 0;
    double r = std::frexp(u2d(t.get_reg(0), t.get_reg(1)), &exp);
    if (t.get_reg(2)) guest_write<int32_t>(t.get_reg(2), exp);
    t.ret_f64(r);
}
void hle_frexpf(GuestThread& t) {
    int exp = 0;
    float r = std::frexp(u2f(t.get_reg(0)), &exp);
    if (t.get_reg(1)) guest_write<int32_t>(t.get_reg(1), exp);
    t.ret_f32(r);
}
void hle_modf(GuestThread& t) {
    double ip = 0;
    double r = std::modf(u2d(t.get_reg(0), t.get_reg(1)), &ip);
    if (t.get_reg(2)) guest_write(t.get_reg(2), ip);
    t.ret_f64(r);
}
void hle_modff(GuestThread& t) {
    float ip = 0;
    float r = std::modff(u2f(t.get_reg(0)), &ip);
    if (t.get_reg(1)) guest_write(t.get_reg(1), ip);
    t.ret_f32(r);
}
void hle_isnan(GuestThread& t) { t.ret_s32(std::isnan(u2d(t.get_reg(0), t.get_reg(1))) ? 1 : 0); }
void hle_isnanf(GuestThread& t) { t.ret_s32(std::isnan(u2f(t.get_reg(0))) ? 1 : 0); }
void hle_isinf(GuestThread& t) { t.ret_s32(std::isinf(u2d(t.get_reg(0), t.get_reg(1))) ? 1 : 0); }
void hle_isinff(GuestThread& t) { t.ret_s32(std::isinf(u2f(t.get_reg(0))) ? 1 : 0); }
void hle_isfinite(GuestThread& t) { t.ret_s32(std::isfinite(u2d(t.get_reg(0), t.get_reg(1))) ? 1 : 0); }
void hle_isfinitef(GuestThread& t) { t.ret_s32(std::isfinite(u2f(t.get_reg(0))) ? 1 : 0); }

// ---------- ARM32 EABI Arithmetic & Softfp Helpers ----------
void hle_aeabi_idiv(GuestThread& t) {
    int32_t a = static_cast<int32_t>(t.get_reg(0)), b = static_cast<int32_t>(t.get_reg(1));
    t.ret_s32(b ? (a / b) : 0);
}
void hle_aeabi_uidiv(GuestThread& t) {
    uint32_t a = t.get_reg(0), b = t.get_reg(1);
    t.ret_u32(b ? (a / b) : 0);
}
void hle_aeabi_idivmod(GuestThread& t) {
    int32_t a = static_cast<int32_t>(t.get_reg(0)), b = static_cast<int32_t>(t.get_reg(1));
    int32_t q = b ? (a / b) : 0;
    int32_t r = b ? (a % b) : 0;
    t.set_reg(0, static_cast<uint32_t>(q));
    t.set_reg(1, static_cast<uint32_t>(r));
}
void hle_aeabi_uidivmod(GuestThread& t) {
    uint32_t a = t.get_reg(0), b = t.get_reg(1);
    uint32_t q = b ? (a / b) : 0;
    uint32_t r = b ? (a % b) : 0;
    t.set_reg(0, q);
    t.set_reg(1, r);
}
void hle_aeabi_ldivmod(GuestThread& t) {
    int64_t a = static_cast<int64_t>(t.get_reg(0) | (uint64_t(t.get_reg(1)) << 32));
    int64_t b = static_cast<int64_t>(t.get_reg(2) | (uint64_t(t.get_reg(3)) << 32));
    uint64_t q = b ? static_cast<uint64_t>(a / b) : 0;
    uint64_t r = b ? static_cast<uint64_t>(a % b) : 0;
    t.set_reg(0, static_cast<uint32_t>(q));
    t.set_reg(1, static_cast<uint32_t>(q >> 32));
    t.set_reg(2, static_cast<uint32_t>(r));
    t.set_reg(3, static_cast<uint32_t>(r >> 32));
}
void hle_aeabi_uldivmod(GuestThread& t) {
    uint64_t a = t.get_reg(0) | (uint64_t(t.get_reg(1)) << 32);
    uint64_t b = t.get_reg(2) | (uint64_t(t.get_reg(3)) << 32);
    uint64_t q = b ? (a / b) : 0;
    uint64_t r = b ? (a % b) : 0;
    t.set_reg(0, static_cast<uint32_t>(q));
    t.set_reg(1, static_cast<uint32_t>(q >> 32));
    t.set_reg(2, static_cast<uint32_t>(r));
    t.set_reg(3, static_cast<uint32_t>(r >> 32));
}

void hle_aeabi_f2d(GuestThread& t) { t.ret_f64(static_cast<double>(u2f(t.get_reg(0)))); }
void hle_aeabi_d2f(GuestThread& t) { t.ret_f32(static_cast<float>(u2d(t.get_reg(0), t.get_reg(1)))); }
void hle_aeabi_i2d(GuestThread& t) { t.ret_f64(static_cast<double>(static_cast<int32_t>(t.get_reg(0)))); }
void hle_aeabi_ui2d(GuestThread& t) { t.ret_f64(static_cast<double>(t.get_reg(0))); }
void hle_aeabi_l2d(GuestThread& t) { t.ret_f64(static_cast<double>(static_cast<int64_t>(t.get_reg(0) | (uint64_t(t.get_reg(1)) << 32)))); }
void hle_aeabi_ul2d(GuestThread& t) { t.ret_f64(static_cast<double>(t.get_reg(0) | (uint64_t(t.get_reg(1)) << 32))); }
void hle_aeabi_d2iz(GuestThread& t) { t.ret_s32(static_cast<int32_t>(u2d(t.get_reg(0), t.get_reg(1)))); }
void hle_aeabi_d2uiz(GuestThread& t) { t.ret_u32(static_cast<uint32_t>(u2d(t.get_reg(0), t.get_reg(1)))); }
void hle_aeabi_d2lz(GuestThread& t) { t.ret_u64(static_cast<uint64_t>(static_cast<int64_t>(u2d(t.get_reg(0), t.get_reg(1))))); }
void hle_aeabi_d2ulz(GuestThread& t) { t.ret_u64(static_cast<uint64_t>(u2d(t.get_reg(0), t.get_reg(1)))); }
void hle_aeabi_i2f(GuestThread& t) { t.ret_f32(static_cast<float>(static_cast<int32_t>(t.get_reg(0)))); }
void hle_aeabi_ui2f(GuestThread& t) { t.ret_f32(static_cast<float>(t.get_reg(0))); }
void hle_aeabi_l2f(GuestThread& t) { t.ret_f32(static_cast<float>(static_cast<int64_t>(t.get_reg(0) | (uint64_t(t.get_reg(1)) << 32)))); }
void hle_aeabi_ul2f(GuestThread& t) { t.ret_f32(static_cast<float>(t.get_reg(0) | (uint64_t(t.get_reg(1)) << 32))); }
void hle_aeabi_f2iz(GuestThread& t) { t.ret_s32(static_cast<int32_t>(u2f(t.get_reg(0)))); }
void hle_aeabi_f2uiz(GuestThread& t) { t.ret_u32(static_cast<uint32_t>(u2f(t.get_reg(0)))); }
void hle_aeabi_f2lz(GuestThread& t) { t.ret_u64(static_cast<uint64_t>(static_cast<int64_t>(u2f(t.get_reg(0))))); }
void hle_aeabi_f2ulz(GuestThread& t) { t.ret_u64(static_cast<uint64_t>(u2f(t.get_reg(0)))); }

void hle_aeabi_dadd(GuestThread& t) { t.ret_f64(u2d(t.get_reg(0), t.get_reg(1)) + u2d(t.get_reg(2), t.get_reg(3))); }
void hle_aeabi_dsub(GuestThread& t) { t.ret_f64(u2d(t.get_reg(0), t.get_reg(1)) - u2d(t.get_reg(2), t.get_reg(3))); }
void hle_aeabi_drsub(GuestThread& t) { t.ret_f64(u2d(t.get_reg(2), t.get_reg(3)) - u2d(t.get_reg(0), t.get_reg(1))); }
void hle_aeabi_dmul(GuestThread& t) { t.ret_f64(u2d(t.get_reg(0), t.get_reg(1)) * u2d(t.get_reg(2), t.get_reg(3))); }
void hle_aeabi_ddiv(GuestThread& t) { t.ret_f64(u2d(t.get_reg(0), t.get_reg(1)) / u2d(t.get_reg(2), t.get_reg(3))); }
void hle_aeabi_dcmpeq(GuestThread& t) { t.ret_s32(u2d(t.get_reg(0), t.get_reg(1)) == u2d(t.get_reg(2), t.get_reg(3)) ? 1 : 0); }
void hle_aeabi_dcmplt(GuestThread& t) { t.ret_s32(u2d(t.get_reg(0), t.get_reg(1)) < u2d(t.get_reg(2), t.get_reg(3)) ? 1 : 0); }
void hle_aeabi_dcmple(GuestThread& t) { t.ret_s32(u2d(t.get_reg(0), t.get_reg(1)) <= u2d(t.get_reg(2), t.get_reg(3)) ? 1 : 0); }
void hle_aeabi_dcmpge(GuestThread& t) { t.ret_s32(u2d(t.get_reg(0), t.get_reg(1)) >= u2d(t.get_reg(2), t.get_reg(3)) ? 1 : 0); }
void hle_aeabi_dcmpgt(GuestThread& t) { t.ret_s32(u2d(t.get_reg(0), t.get_reg(1)) > u2d(t.get_reg(2), t.get_reg(3)) ? 1 : 0); }
void hle_aeabi_dcmpun(GuestThread& t) {
    double a = u2d(t.get_reg(0), t.get_reg(1)), b = u2d(t.get_reg(2), t.get_reg(3));
    t.ret_s32((std::isnan(a) || std::isnan(b)) ? 1 : 0);
}

void hle_aeabi_fadd(GuestThread& t) { t.ret_f32(u2f(t.get_reg(0)) + u2f(t.get_reg(1))); }
void hle_aeabi_fsub(GuestThread& t) { t.ret_f32(u2f(t.get_reg(0)) - u2f(t.get_reg(1))); }
void hle_aeabi_frsub(GuestThread& t) { t.ret_f32(u2f(t.get_reg(1)) - u2f(t.get_reg(0))); }
void hle_aeabi_fmul(GuestThread& t) { t.ret_f32(u2f(t.get_reg(0)) * u2f(t.get_reg(1))); }
void hle_aeabi_fdiv(GuestThread& t) { t.ret_f32(u2f(t.get_reg(0)) / u2f(t.get_reg(1))); }
void hle_aeabi_fcmpeq(GuestThread& t) { t.ret_s32(u2f(t.get_reg(0)) == u2f(t.get_reg(1)) ? 1 : 0); }
void hle_aeabi_fcmplt(GuestThread& t) { t.ret_s32(u2f(t.get_reg(0)) < u2f(t.get_reg(1)) ? 1 : 0); }
void hle_aeabi_fcmple(GuestThread& t) { t.ret_s32(u2f(t.get_reg(0)) <= u2f(t.get_reg(1)) ? 1 : 0); }
void hle_aeabi_fcmpge(GuestThread& t) { t.ret_s32(u2f(t.get_reg(0)) >= u2f(t.get_reg(1)) ? 1 : 0); }
void hle_aeabi_fcmpgt(GuestThread& t) { t.ret_s32(u2f(t.get_reg(0)) > u2f(t.get_reg(1)) ? 1 : 0); }
void hle_aeabi_fcmpun(GuestThread& t) {
    float a = u2f(t.get_reg(0)), b = u2f(t.get_reg(1));
    t.ret_s32((std::isnan(a) || std::isnan(b)) ? 1 : 0);
}

// ---------- Signals / Setjmp / Unwind / Dl / Qsort ----------
void hle_abort(GuestThread& t) { LOGE("Guest called abort()"); t.DumpCrash("ABORT", t.get_lr()); t.Halt(); }
void hle_exit(GuestThread& t) { LOGI("Guest called exit(%d)", static_cast<int>(t.get_reg(0))); t.Halt(); }
void hle_raise(GuestThread& t) { t.ret_s32(send_guest_signal_by_tid(t.guest_tid(), static_cast<int>(t.get_reg(0)))); }
void hle_bsd_signal(GuestThread& t) {
    int sig = static_cast<int>(t.get_reg(0));
    uint32_t handler_va = t.get_reg(1);
    GuestSigAction old_act{};
    GuestSigAction act{handler_va, 0, 0x10000000u /*SA_RESTART*/, 0};
    set_guest_sigaction(sig, act, &old_act);
    t.ret_u32(old_act.handler_va);
}
void hle_sigaction(GuestThread& t) {
    int sig = static_cast<int>(t.get_reg(0));
    uint32_t act_va = t.get_reg(1);
    uint32_t old_va = t.get_reg(2);
    if (sig <= 0 || sig >= 65) { set_guest_errno(t, EINVAL); t.ret_s32(-1); return; }
    GuestSigAction old_act{};
    if (act_va) {
        GuestSigAction act{};
        act.handler_va = guest_read<uint32_t>(act_va + 0);
        act.mask = guest_read<uint32_t>(act_va + 4);
        act.flags = guest_read<uint32_t>(act_va + 8);
        act.restorer = guest_read<uint32_t>(act_va + 12);
        set_guest_sigaction(sig, act, &old_act);
    } else {
        get_guest_sigaction(sig, &old_act);
    }
    if (old_va) {
        guest_write<uint32_t>(old_va + 0, old_act.handler_va);
        guest_write<uint32_t>(old_va + 4, old_act.mask);
        guest_write<uint32_t>(old_va + 8, old_act.flags);
        guest_write<uint32_t>(old_va + 12, old_act.restorer);
    }
    t.ret_s32(0);
}
void hle_pthread_sigmask(GuestThread& t) {
    int how = static_cast<int>(t.get_reg(0));
    uint32_t set_va = t.get_reg(1);
    uint32_t old_va = t.get_reg(2);
    uint32_t new_mask = set_va ? guest_read<uint32_t>(set_va) : 0;
    uint32_t old_mask = t.swap_sig_mask(how, new_mask, set_va != 0);
    if (old_va) guest_write<uint32_t>(old_va, old_mask);
    t.ret_s32(0);
}
void hle_sigprocmask(GuestThread& t) {
    hle_pthread_sigmask(t);
}
void hle_pthread_kill(GuestThread& t) {
    int r = send_guest_signal_by_tid(t.get_reg(0), static_cast<int>(t.get_reg(1)));
    t.ret_s32(r);
}
void hle_tkill(GuestThread& t) {
    int r = send_guest_signal_by_os_tid(static_cast<int>(t.get_reg(0)), static_cast<int>(t.get_reg(1)));
    if (r != 0) { set_guest_errno(t, r); t.ret_s32(-1); return; }
    t.ret_s32(0);
}
void hle_kill(GuestThread& t) {
    int pid = static_cast<int>(t.get_reg(0));
    int sig = static_cast<int>(t.get_reg(1));
    if (pid == getpid() || pid <= 0) {
        int r = send_guest_signal_by_tid(t.guest_tid(), sig);
        if (r != 0) { set_guest_errno(t, r); t.ret_s32(-1); return; }
        t.ret_s32(0);
        return;
    }
    int r = kill(pid, sig);
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_sigsuspend(GuestThread& t) {
    uint32_t mask_va = t.get_reg(0);
    uint32_t temp_mask = mask_va ? guest_read<uint32_t>(mask_va) : 0;
    int r = t.sigsuspend_wait(temp_mask);
    t.ret_s32(r);
}
void hle_assert2(GuestThread& t) {
    LOGE("Guest __assert2: %s:%d %s: %s", guest_str(t.get_reg(0)), static_cast<int>(t.get_reg(1)),
         guest_str(t.get_reg(2)), guest_str(t.get_reg(3)));
    t.Halt();
}
void hle_errno(GuestThread& t) { t.ret_u32(t.tls_base() + 8); }
void hle_stack_chk_fail(GuestThread& t) { LOGE("Guest __stack_chk_fail!"); t.DumpCrash("STACK_CHK", t.get_lr()); t.Halt(); }
void hle_cxa_atexit(GuestThread& t) { t.ret_s32(0); }
void hle_cxa_finalize(GuestThread&) {}
void hle_gnu_Unwind_Find_exidx(GuestThread& t) {
    int32_t cnt = 0;
    uint32_t va = find_exidx_for_pc(t.get_reg(0), &cnt);
    if (t.get_reg(1)) guest_write(t.get_reg(1), cnt);
    t.ret_u32(va);
}

void hle_setjmp(GuestThread& t) {
    uint32_t buf = t.get_reg(0);
    for (int i = 0; i < 8; ++i) {
        guest_write<uint32_t>(buf + i * 4, t.get_reg(4 + i)); // r4..r11
    }
    guest_write<uint32_t>(buf + 32, t.get_sp());
    guest_write<uint32_t>(buf + 36, t.get_lr());
    for (int i = 0; i < 8; ++i) {
        guest_write<uint64_t>(buf + 40 + i * 8, t.get_d_reg(8 + i)); // d8..d15
    }
    t.ret_s32(0);
}
void hle_longjmp(GuestThread& t) {
    uint32_t buf = t.get_reg(0);
    int32_t val = static_cast<int32_t>(t.get_reg(1));
    if (val == 0) val = 1;
    for (int i = 0; i < 8; ++i) {
        t.set_reg(4 + i, guest_read<uint32_t>(buf + i * 4));
    }
    t.set_sp(guest_read<uint32_t>(buf + 32));
    uint32_t lr = guest_read<uint32_t>(buf + 36);
    t.set_lr(lr);
    for (int i = 0; i < 8; ++i) {
        t.set_d_reg(8 + i, guest_read<uint64_t>(buf + 40 + i * 8));
    }
    t.ret_s32(val);
    t.set_pc(lr);
    t.mark_pc_overridden();
}

void hle_dlopen(GuestThread& t) {
    const char* path = guest_str(t.get_reg(0));
    if (!path) { t.ret_u32(0x1); return; }
    LoadedElf* e = load_elf32_by_name(path, /*silent_if_missing=*/true);
    if (e) {
        t.ret_u32(e->base_addr);
        return;
    }
    // Return pseudo-handle for HLE-emulated Android system libraries so dlsym() succeeds
    const char* slash = std::strrchr(path, '/');
    const char* base = slash ? (slash + 1) : path;
    static const char* kSystemHleLibs[] = {
        "libc.so", "libm.so", "libdl.so", "liblog.so", "libz.so",
        "libEGL.so", "libGLESv1_CM.so", "libGLESv2.so", "libGLESv3.so",
        "libOpenSLES.so", "libandroid.so", "libstdc++.so", "libjnigraphics.so"
    };
    for (const char* lib : kSystemHleLibs) {
        if (std::strcmp(base, lib) == 0) {
            t.ret_u32(0x2);
            return;
        }
    }
    t.ret_u32(0);
}
void hle_dlsym(GuestThread& t) {
    const char* name = guest_str(t.get_reg(1));
    if (!name) { t.ret_u32(0); return; }
    uint32_t va = find_guest_symbol(name);
    if (!va) va = find_hle_data_symbol(name);
    if (!va) va = find_hle_thunk(name);
    t.ret_u32(va);
}
void hle_dlclose(GuestThread& t) { t.ret_s32(0); }
void hle_dlerror(GuestThread& t) { t.ret_u32(0); }

void hle_lrand48(GuestThread& t) { t.ret_s32(static_cast<int32_t>(lrand48())); }
void hle_srand48(GuestThread& t) { srand48(static_cast<long>(static_cast<int32_t>(t.get_reg(0)))); }

void hle_getauxval(GuestThread& t) {
    uint32_t type = t.get_reg(0);
    switch (type) {
        case 16: /* AT_HWCAP */
            t.ret_u32(0x001fb8d7u);
            break;
        case 26: /* AT_HWCAP2 */
            t.ret_u32(0x0000001fu);
            break;
        case 6: /* AT_PAGESZ */
            t.ret_u32(4096u);
            break;
        case 17: /* AT_CLKTCK */
            t.ret_u32(100u);
            break;
        default:
            t.ret_u32(0u);
            break;
    }
}

void hle_qsort(GuestThread& t) {
    uint32_t base = t.get_reg(0);
    uint32_t nmemb = t.get_reg(1);
    uint32_t size = t.get_reg(2);
    uint32_t cmp_va = t.get_reg(3);
    if (!base || nmemb <= 1 || !size || !cmp_va) return;
    // Iterative quicksort / insertion sort calling guest comparator
    std::vector<uint8_t> tmp(size);
    auto swap_elem = [&](uint32_t a, uint32_t b) {
        if (a == b) return;
        uint8_t* pa = g_guest_base + base + a * size;
        uint8_t* pb = g_guest_base + base + b * size;
        std::memcpy(tmp.data(), pa, size);
        std::memcpy(pa, pb, size);
        std::memcpy(pb, tmp.data(), size);
    };
    auto cmp_elem = [&](uint32_t a, uint32_t b) -> int32_t {
        uint32_t regs[4] = {base + a * size, base + b * size, 0, 0};
        return static_cast<int32_t>(t.CallGuest(cmp_va, regs));
    };
    std::vector<std::pair<int32_t, int32_t>> stack;
    stack.push_back({0, static_cast<int32_t>(nmemb) - 1});
    while (!stack.empty()) {
        auto [lo, hi] = stack.back();
        stack.pop_back();
        if (hi - lo < 16) {
            for (int32_t i = lo + 1; i <= hi; ++i) {
                for (int32_t j = i; j > lo && cmp_elem(j - 1, j) > 0; --j) swap_elem(j - 1, j);
            }
            continue;
        }
        int32_t mid = lo + (hi - lo) / 2;
        swap_elem(mid, hi);
        int32_t p = lo;
        for (int32_t i = lo; i < hi; ++i) {
            if (cmp_elem(i, hi) < 0) { swap_elem(i, p); ++p; }
        }
        swap_elem(p, hi);
        if (p - 1 > lo) stack.push_back({lo, p - 1});
        if (p + 1 < hi) stack.push_back({p + 1, hi});
    }
}

void hle_bsearch(GuestThread& t) {
    uint32_t key = t.get_reg(0);
    uint32_t base = t.get_reg(1);
    uint32_t nmemb = t.get_reg(2);
    uint32_t size = t.get_reg(3);
    uint32_t cmp_va = guest_read<uint32_t>(t.get_sp());
    int32_t lo = 0, hi = static_cast<int32_t>(nmemb) - 1;
    while (lo <= hi) {
        int32_t mid = lo + (hi - lo) / 2;
        uint32_t elem = base + static_cast<uint32_t>(mid) * size;
        uint32_t regs[4] = {key, elem, 0, 0};
        int32_t c = static_cast<int32_t>(t.CallGuest(cmp_va, regs));
        if (c == 0) { t.ret_u32(elem); return; }
        if (c < 0) hi = mid - 1; else lo = mid + 1;
    }
    t.ret_u32(0);
}

void hle_syscall(GuestThread& t) {
    uint32_t num = t.get_reg(0);
    if (num == 224 /* __NR_gettid */) { t.ret_s32(gettid()); return; }
    if (num == 20 /* __NR_getpid */) { t.ret_s32(getpid()); return; }
    if (num == 263 /* __NR_clock_gettime */) {
        struct timespec ts{};
        int r = clock_gettime(static_cast<clockid_t>(t.get_reg(1)), &ts);
        if (r == 0 && t.get_reg(2)) {
            BionicTimespec32 g{static_cast<int32_t>(ts.tv_sec), static_cast<int32_t>(ts.tv_nsec)};
            guest_write(t.get_reg(2), g);
        }
        t.ret_s32(r);
        return;
    }
    if (num == 0xF0002 /* __ARM_NR_cacheflush */) {
        uint32_t s = t.get_reg(1);
        uint32_t e = t.get_reg(2);
        invalidate_jit_cache_range(s, (e > s) ? (e - s) : 0);
        t.ret_s32(0);
        return;
    }
    t.ret_s32(-1);
}

// ---------- Pthread ----------
constexpr uint32_t MUTEX_TAG = 0x544D5554u;
constexpr uint32_t COND_TAG  = 0x54434E44u;

std::mutex g_pt_mutex;
std::unordered_map<uint32_t, pthread_mutex_t*> g_mutex_map;
std::unordered_map<uint32_t, pthread_cond_t*> g_cond_map;
std::unordered_map<uint32_t, pthread_mutexattr_t*> g_mattr_map;
std::unordered_map<uint32_t, pthread_attr_t*> g_attr_map;
std::unordered_map<uint32_t, pthread_key_t> g_key_map;
uint32_t g_next_key_id = 1;
thread_local uint32_t tl_guest_tid = 0;

static pthread_mutex_t* get_or_init_mutex(uint32_t va) {
    if (!va) return nullptr;
    std::lock_guard<std::mutex> lock(g_pt_mutex);
    uint32_t val = guest_read<uint32_t>(va);
    auto it = g_mutex_map.find(va);
    if (it != g_mutex_map.end()) {
        if (val == MUTEX_TAG) return it->second;
        if (val == 0 || val == 0x4000u || val == 0x8000u) {
            pthread_mutex_destroy(it->second);
            delete it->second;
            g_mutex_map.erase(it);
        } else {
            return it->second;
        }
    }
    auto* m = new pthread_mutex_t;
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    if (val == 0x4000u) pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
    else if (val == 0x8000u) pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK);
    pthread_mutex_init(m, &attr);
    pthread_mutexattr_destroy(&attr);
    g_mutex_map[va] = m;
    guest_write<uint32_t>(va, MUTEX_TAG);
    return m;
}

static pthread_cond_t* get_or_init_cond(uint32_t va) {
    if (!va) return nullptr;
    std::lock_guard<std::mutex> lock(g_pt_mutex);
    uint32_t val = guest_read<uint32_t>(va);
    auto it = g_cond_map.find(va);
    if (it != g_cond_map.end()) {
        if (val == COND_TAG) return it->second;
        if (val == 0) {
            pthread_cond_destroy(it->second);
            delete it->second;
            g_cond_map.erase(it);
        } else {
            return it->second;
        }
    }
    auto* c = new pthread_cond_t;
    pthread_cond_init(c, nullptr);
    g_cond_map[va] = c;
    guest_write<uint32_t>(va, COND_TAG);
    return c;
}

void hle_pthread_mutexattr_init(GuestThread& t) {
    auto* a = new pthread_mutexattr_t;
    int r = pthread_mutexattr_init(a);
    { std::lock_guard<std::mutex> lock(g_pt_mutex); g_mattr_map[t.get_reg(0)] = a; }
    t.ret_s32(r);
}
void hle_pthread_mutexattr_destroy(GuestThread& t) {
    pthread_mutexattr_t* a = nullptr;
    { std::lock_guard<std::mutex> lock(g_pt_mutex); auto it = g_mattr_map.find(t.get_reg(0)); if (it != g_mattr_map.end()) { a = it->second; g_mattr_map.erase(it); } }
    int r = a ? pthread_mutexattr_destroy(a) : 0;
    delete a;
    t.ret_s32(r);
}
void hle_pthread_mutexattr_settype(GuestThread& t) {
    std::lock_guard<std::mutex> lock(g_pt_mutex);
    auto it = g_mattr_map.find(t.get_reg(0));
    t.ret_s32(it != g_mattr_map.end() ? pthread_mutexattr_settype(it->second, static_cast<int>(t.get_reg(1))) : EINVAL);
}
void hle_pthread_mutex_init(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    pthread_mutexattr_t* a = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        auto old_it = g_mutex_map.find(va);
        if (old_it != g_mutex_map.end()) {
            pthread_mutex_destroy(old_it->second);
            delete old_it->second;
            g_mutex_map.erase(old_it);
        }
        if (t.get_reg(1)) { auto it = g_mattr_map.find(t.get_reg(1)); if (it != g_mattr_map.end()) a = it->second; }
        auto* m = new pthread_mutex_t;
        int r = pthread_mutex_init(m, a);
        g_mutex_map[va] = m;
        guest_write<uint32_t>(va, MUTEX_TAG);
        t.ret_s32(r);
    }
}
void hle_pthread_mutex_destroy(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    pthread_mutex_t* m = nullptr;
    { std::lock_guard<std::mutex> lock(g_pt_mutex); auto it = g_mutex_map.find(va); if (it != g_mutex_map.end()) { m = it->second; g_mutex_map.erase(it); } }
    if (va) guest_write<uint32_t>(va, 0);
    int r = m ? pthread_mutex_destroy(m) : 0;
    delete m;
    t.ret_s32(r);
}
static struct timespec realtime_plus_ms(int ms) {
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += ms / 1000;
    ts.tv_nsec += static_cast<long>(ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    return ts;
}
static bool ts_earlier(const struct timespec& a, const struct timespec& b) {
    return (a.tv_sec < b.tv_sec) || (a.tv_sec == b.tv_sec && a.tv_nsec < b.tv_nsec);
}

void hle_pthread_mutex_lock(GuestThread& t) {
    pthread_mutex_t* m = get_or_init_mutex(t.get_reg(0));
    if (!m) { t.ret_s32(EINVAL); return; }
    if (pthread_mutex_trylock(m) == 0) { t.ret_s32(0); return; }
    while (true) {
        struct timespec slice = realtime_plus_ms(10);
        int r = pthread_mutex_timedlock(m, &slice);
        if (r == ETIMEDOUT) {
            if (t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
            continue;
        }
        t.ret_s32(r);
        return;
    }
}
void hle_pthread_mutex_trylock(GuestThread& t) { pthread_mutex_t* m = get_or_init_mutex(t.get_reg(0)); t.ret_s32(m ? pthread_mutex_trylock(m) : EINVAL); }
void hle_pthread_mutex_unlock(GuestThread& t) { pthread_mutex_t* m = get_or_init_mutex(t.get_reg(0)); t.ret_s32(m ? pthread_mutex_unlock(m) : EINVAL); }

void hle_pthread_cond_init(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    auto* c = new pthread_cond_t;
    int r = pthread_cond_init(c, nullptr);
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        auto old_it = g_cond_map.find(va);
        if (old_it != g_cond_map.end()) {
            pthread_cond_destroy(old_it->second);
            delete old_it->second;
            g_cond_map.erase(old_it);
        }
        g_cond_map[va] = c;
        guest_write<uint32_t>(va, COND_TAG);
    }
    t.ret_s32(r);
}
void hle_pthread_cond_destroy(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    pthread_cond_t* c = nullptr;
    { std::lock_guard<std::mutex> lock(g_pt_mutex); auto it = g_cond_map.find(va); if (it != g_cond_map.end()) { c = it->second; g_cond_map.erase(it); } }
    if (va) guest_write<uint32_t>(va, 0);
    int r = c ? pthread_cond_destroy(c) : 0;
    delete c;
    t.ret_s32(r);
}
void hle_pthread_cond_signal(GuestThread& t) { pthread_cond_t* c = get_or_init_cond(t.get_reg(0)); t.ret_s32(c ? pthread_cond_signal(c) : EINVAL); }
void hle_pthread_cond_broadcast(GuestThread& t) { pthread_cond_t* c = get_or_init_cond(t.get_reg(0)); t.ret_s32(c ? pthread_cond_broadcast(c) : EINVAL); }
void hle_pthread_cond_wait(GuestThread& t) {
    pthread_cond_t* c = get_or_init_cond(t.get_reg(0));
    pthread_mutex_t* m = get_or_init_mutex(t.get_reg(1));
    if (!c || !m) { t.ret_s32(EINVAL); return; }
    while (true) {
        struct timespec slice = realtime_plus_ms(10);
        int r = pthread_cond_timedwait(c, m, &slice);
        if (r == ETIMEDOUT) {
            if (t.has_pending_unmasked_signals()) {
                pthread_mutex_unlock(m);
                t.deliver_pending_signals(0, false);
                pthread_mutex_lock(m);
            }
            continue;
        }
        if (t.has_pending_unmasked_signals()) {
            pthread_mutex_unlock(m);
            t.deliver_pending_signals(0, false);
            pthread_mutex_lock(m);
        }
        t.ret_s32(r);
        return;
    }
}
void hle_pthread_cond_timedwait(GuestThread& t) {
    pthread_cond_t* c = get_or_init_cond(t.get_reg(0));
    pthread_mutex_t* m = get_or_init_mutex(t.get_reg(1));
    BionicTimespec32 ts32 = guest_read<BionicTimespec32>(t.get_reg(2));
    if (ts32.tv_nsec < 0 || ts32.tv_nsec >= 1000000000) {
        t.ret_s32(EINVAL);
        return;
    }
    if (!c || !m) { t.ret_s32(EINVAL); return; }
    struct timespec ts{ts32.tv_sec, ts32.tv_nsec};
    while (true) {
        struct timespec slice = realtime_plus_ms(10);
        bool capped = ts_earlier(slice, ts);
        struct timespec wait_ts = capped ? slice : ts;
        int r = pthread_cond_timedwait(c, m, &wait_ts);
        if (r == ETIMEDOUT && capped) {
            if (t.has_pending_unmasked_signals()) {
                pthread_mutex_unlock(m);
                t.deliver_pending_signals(0, false);
                pthread_mutex_lock(m);
            }
            continue;
        }
        if (t.has_pending_unmasked_signals()) {
            pthread_mutex_unlock(m);
            t.deliver_pending_signals(0, false);
            pthread_mutex_lock(m);
        }
        t.ret_s32(r);
        return;
    }
}

void hle_pthread_attr_init(GuestThread& t) {
    auto* a = new pthread_attr_t;
    int r = pthread_attr_init(a);
    { std::lock_guard<std::mutex> lock(g_pt_mutex); g_attr_map[t.get_reg(0)] = a; }
    t.ret_s32(r);
}
void hle_pthread_attr_destroy(GuestThread& t) {
    pthread_attr_t* a = nullptr;
    { std::lock_guard<std::mutex> lock(g_pt_mutex); auto it = g_attr_map.find(t.get_reg(0)); if (it != g_attr_map.end()) { a = it->second; g_attr_map.erase(it); } }
    int r = a ? pthread_attr_destroy(a) : 0;
    delete a;
    t.ret_s32(r);
}
void hle_pthread_attr_getdetachstate(GuestThread& t) {
    std::lock_guard<std::mutex> lock(g_pt_mutex);
    auto it = g_attr_map.find(t.get_reg(0));
    int ds = PTHREAD_CREATE_JOINABLE;
    int r = (it != g_attr_map.end()) ? pthread_attr_getdetachstate(it->second, &ds) : EINVAL;
    if (t.get_reg(1)) guest_write<int32_t>(t.get_reg(1), ds);
    t.ret_s32(r);
}
void hle_pthread_attr_setdetachstate(GuestThread& t) {
    std::lock_guard<std::mutex> lock(g_pt_mutex);
    auto it = g_attr_map.find(t.get_reg(0));
    t.ret_s32((it != g_attr_map.end()) ? pthread_attr_setdetachstate(it->second, static_cast<int>(t.get_reg(1))) : EINVAL);
}
void hle_pthread_attr_setstacksize(GuestThread& t) { t.ret_s32(0); }

struct GuestThreadStart {
    uint32_t fn_va;
    uint32_t arg_va;
    uint32_t gid;
};
static void* guest_pthread_entry(void* p) {
    std::unique_ptr<GuestThreadStart> st(static_cast<GuestThreadStart*>(p));
    tl_guest_tid = st->gid;
    GuestThread* gt = GuestThread::ensure_current();
    gt->set_guest_tid(st->gid);
    uint32_t regs[4] = {st->arg_va, 0, 0, 0};
    uint64_t ret = gt->CallGuest(st->fn_va, regs);
    return reinterpret_cast<void*>(static_cast<uintptr_t>(static_cast<uint32_t>(ret)));
}

std::unordered_map<uint32_t, pthread_t> g_threads;
uint32_t g_next_tid = 100;

void hle_pthread_create(GuestThread& t) {
    uint32_t tid_out_va = t.get_reg(0);
    uint32_t attr_va = t.get_reg(1);
    uint32_t fn_va = t.get_reg(2);
    uint32_t arg_va = t.get_reg(3);
    pthread_attr_t* a = nullptr;
    uint32_t gid = 0;
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        if (attr_va) { auto it = g_attr_map.find(attr_va); if (it != g_attr_map.end()) a = it->second; }
        gid = g_next_tid++;
    }
    auto* st = new GuestThreadStart{fn_va, arg_va, gid};
    pthread_t pt{};
    int r = pthread_create(&pt, a, guest_pthread_entry, st);
    if (r != 0) { delete st; t.ret_s32(r); return; }
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        g_threads[gid] = pt;
    }
    if (tid_out_va) guest_write(tid_out_va, gid);
    t.ret_s32(0);
}
void hle_pthread_join(GuestThread& t) {
    pthread_t pt{};
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        auto it = g_threads.find(t.get_reg(0));
        if (it == g_threads.end()) { t.ret_s32(ESRCH); return; }
        pt = it->second;
        g_threads.erase(it);
    }
    void* res = nullptr;
    int r = pthread_join(pt, &res);
    if (r == 0 && t.get_reg(1)) guest_write<uint32_t>(t.get_reg(1), static_cast<uint32_t>(reinterpret_cast<uintptr_t>(res)));
    t.ret_s32(r);
}
void hle_pthread_detach(GuestThread& t) {
    pthread_t pt{};
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        auto it = g_threads.find(t.get_reg(0));
        if (it == g_threads.end()) { t.ret_s32(ESRCH); return; }
        pt = it->second;
        g_threads.erase(it);
    }
    t.ret_s32(pthread_detach(pt));
}
void hle_pthread_exit(GuestThread& t) { t.Halt(); }
void hle_pthread_self(GuestThread& t) {
    if (tl_guest_tid == 0) {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        tl_guest_tid = g_next_tid++;
        g_threads[tl_guest_tid] = pthread_self();
    }
    t.set_guest_tid(tl_guest_tid);
    t.ret_u32(tl_guest_tid);
}
void hle_pthread_equal(GuestThread& t) { t.ret_s32(t.get_reg(0) == t.get_reg(1) ? 1 : 0); }
void hle_pthread_once(GuestThread& t) {
    uint32_t once_va = t.get_reg(0);
    uint32_t init_fn = t.get_reg(1);
    uint32_t* p = reinterpret_cast<uint32_t*>(g_guest_base + once_va);
    uint32_t expected = 0;
    if (__atomic_compare_exchange_n(p, &expected, 1, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
        uint32_t regs[4] = {};
        t.CallGuest(init_fn, regs);
        __atomic_store_n(p, 2, __ATOMIC_RELEASE);
    } else {
        while (__atomic_load_n(p, __ATOMIC_ACQUIRE) == 1) sched_yield();
    }
    t.ret_s32(0);
}
void hle_pthread_key_create(GuestThread& t) {
    pthread_key_t hk{};
    int r = pthread_key_create(&hk, nullptr);
    if (r == 0) {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        uint32_t kid = g_next_key_id++;
        g_key_map[kid] = hk;
        guest_write(t.get_reg(0), kid);
    }
    t.ret_s32(r);
}
void hle_pthread_key_delete(GuestThread& t) {
    pthread_key_t hk{};
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        auto it = g_key_map.find(t.get_reg(0));
        if (it == g_key_map.end()) { t.ret_s32(EINVAL); return; }
        hk = it->second;
        g_key_map.erase(it);
    }
    t.ret_s32(pthread_key_delete(hk));
}
void hle_pthread_getspecific(GuestThread& t) {
    pthread_key_t hk{};
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        auto it = g_key_map.find(t.get_reg(0));
        if (it == g_key_map.end()) { t.ret_u32(0); return; }
        hk = it->second;
    }
    t.ret_u32(static_cast<uint32_t>(reinterpret_cast<uintptr_t>(pthread_getspecific(hk))));
}
void hle_pthread_setspecific(GuestThread& t) {
    pthread_key_t hk{};
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        auto it = g_key_map.find(t.get_reg(0));
        if (it == g_key_map.end()) { t.ret_s32(EINVAL); return; }
        hk = it->second;
    }
    t.ret_s32(pthread_setspecific(hk, reinterpret_cast<const void*>(static_cast<uintptr_t>(t.get_reg(1)))));
}
void hle_ptrace(GuestThread& t) { t.ret_s32(0); }
void hle_system(GuestThread& t) { t.ret_s32(-1); }

void hle_pthread_attr_setschedpolicy(GuestThread& t) { t.ret_s32(0); }
void hle_pthread_attr_setschedparam(GuestThread& t) { t.ret_s32(0); }
void hle_pthread_condattr_init(GuestThread& t) { t.ret_s32(0); }
void hle_pthread_condattr_destroy(GuestThread& t) { t.ret_s32(0); }
void hle_pthread_condattr_setclock(GuestThread& t) { t.ret_s32(0); }
void hle_pthread_setname_np(GuestThread& t) {
    uint32_t tid = t.get_reg(0);
    const char* name = guest_str(t.get_reg(1));
    pthread_t pt{};
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        auto it = g_threads.find(tid);
        if (it != g_threads.end()) { pt = it->second; found = true; }
    }
    if (!found || !name) { t.ret_s32(0); return; }
    char short_name[16];
    std::snprintf(short_name, sizeof(short_name), "%s", name);
    t.ret_s32(pthread_setname_np(pt, short_name));
}
void hle_pthread_getschedparam(GuestThread& t) { t.ret_s32(0); }
void hle_pthread_setschedparam(GuestThread& t) { t.ret_s32(0); }
void hle_sched_get_priority_min(GuestThread& t) { t.ret_s32(sched_get_priority_min(static_cast<int>(t.get_reg(0)))); }
void hle_sched_yield(GuestThread& t) { t.ret_s32(sched_yield()); }

// POSIX semaphores (Bionic32 sem_t is 4 bytes; store host sem_t* out-of-band)
constexpr uint32_t SEM_TAG = 0x53454D31u;
std::unordered_map<uint32_t, sem_t*> g_sem_map;

sem_t* lookup_sem(uint32_t va) {
    if (!va) return nullptr;
    std::lock_guard<std::mutex> lock(g_pt_mutex);
    if (guest_read<uint32_t>(va) != SEM_TAG) return nullptr;
    auto it = g_sem_map.find(va);
    return (it != g_sem_map.end()) ? it->second : nullptr;
}

void hle_sem_init(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    int pshared = static_cast<int>(t.get_reg(1));
    unsigned int val = t.get_reg(2);
    if (!va) { set_guest_errno(t, EINVAL); t.ret_s32(-1); return; }
    auto* s = new sem_t;
    if (sem_init(s, pshared, val) != 0) {
        set_guest_errno(t, errno);
        delete s;
        t.ret_s32(-1);
        return;
    }
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        auto old_it = g_sem_map.find(va);
        if (old_it != g_sem_map.end()) {
            sem_destroy(old_it->second);
            delete old_it->second;
        }
        g_sem_map[va] = s;
        guest_write<uint32_t>(va, SEM_TAG);
    }
    t.ret_s32(0);
}
void hle_sem_destroy(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    sem_t* s = nullptr;
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        auto it = g_sem_map.find(va);
        if (it != g_sem_map.end()) { s = it->second; g_sem_map.erase(it); }
        if (va) guest_write<uint32_t>(va, 0);
    }
    if (!s) { set_guest_errno(t, EINVAL); t.ret_s32(-1); return; }
    int r = sem_destroy(s);
    if (r < 0) set_guest_errno(t, errno);
    delete s;
    t.ret_s32(r);
}
void hle_sem_wait(GuestThread& t) {
    sem_t* s = lookup_sem(t.get_reg(0));
    if (!s) { set_guest_errno(t, EINVAL); t.ret_s32(-1); return; }
    if (sem_trywait(s) == 0) {
        if (t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
        t.ret_s32(0);
        return;
    }
    while (true) {
        struct timespec slice = realtime_plus_ms(10);
        int r = sem_timedwait(s, &slice);
        if (r == 0) {
            if (t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
            t.ret_s32(0);
            return;
        }
        int err = errno;
        if (err == ETIMEDOUT || err == EINTR) {
            if (t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
            continue;
        }
        set_guest_errno(t, err);
        t.ret_s32(-1);
        return;
    }
}
void hle_sem_trywait(GuestThread& t) {
    sem_t* s = lookup_sem(t.get_reg(0));
    int r = s ? sem_trywait(s) : -1;
    if (r < 0) set_guest_errno(t, s ? errno : EINVAL);
    t.ret_s32(r);
}
void hle_sem_timedwait(GuestThread& t) {
    sem_t* s = lookup_sem(t.get_reg(0));
    BionicTimespec32 ts32 = guest_read<BionicTimespec32>(t.get_reg(1));
    if (!s || ts32.tv_nsec < 0 || ts32.tv_nsec >= 1000000000) {
        set_guest_errno(t, EINVAL);
        t.ret_s32(-1);
        return;
    }
    struct timespec ts{ts32.tv_sec, ts32.tv_nsec};
    while (true) {
        struct timespec slice = realtime_plus_ms(10);
        bool capped = ts_earlier(slice, ts);
        struct timespec wait_ts = capped ? slice : ts;
        int r = sem_timedwait(s, &wait_ts);
        if (r == 0) {
            if (t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
            t.ret_s32(0);
            return;
        }
        int err = errno;
        if (err == EINTR || (err == ETIMEDOUT && capped)) {
            if (t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
            continue;
        }
        if (t.has_pending_unmasked_signals()) t.deliver_pending_signals(0, false);
        set_guest_errno(t, err);
        t.ret_s32(-1);
        return;
    }
}
void hle_sem_post(GuestThread& t) {
    sem_t* s = lookup_sem(t.get_reg(0));
    int r = s ? sem_post(s) : -1;
    if (r < 0) set_guest_errno(t, s ? errno : EINVAL);
    t.ret_s32(r);
}
void hle_sem_getvalue(GuestThread& t) {
    sem_t* s = lookup_sem(t.get_reg(0));
    int sval = 0;
    int r = s ? sem_getvalue(s, &sval) : -1;
    if (r < 0) set_guest_errno(t, s ? errno : EINVAL);
    else if (t.get_reg(1)) guest_write<int32_t>(t.get_reg(1), sval);
    t.ret_s32(r);
}

// ---------- Additional POSIX / Bionic32 / Mono / Unity helpers ----------
void hle_dup(GuestThread& t) {
    int r = dup(static_cast<int>(t.get_reg(0)));
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_dup2(GuestThread& t) {
    int r = dup2(static_cast<int>(t.get_reg(0)), static_cast<int>(t.get_reg(1)));
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_strlcpy(GuestThread& t) {
    char* dst = guest_str_mut(t.get_reg(0));
    const char* src = guest_str(t.get_reg(1));
    uint32_t size = t.get_reg(2);
    size_t slen = src ? std::strlen(src) : 0;
    if (dst && size > 0 && src) {
        size_t copy = (slen < size - 1) ? slen : (size - 1);
        std::memcpy(dst, src, copy);
        dst[copy] = '\0';
    }
    t.ret_u32(static_cast<uint32_t>(slen));
}
void hle_strndup(GuestThread& t) {
    const char* s = guest_str(t.get_reg(0));
    uint32_t n = t.get_reg(1);
    if (!s) { t.ret_u32(0); return; }
    size_t len = strnlen(s, n);
    uint32_t dst = guest_malloc(static_cast<uint32_t>(len + 1));
    if (dst) {
        std::memcpy(guest_to_host(dst), s, len);
        guest_write<uint8_t>(dst + static_cast<uint32_t>(len), 0);
    }
    t.ret_u32(dst);
}
void hle_strcasestr(GuestThread& t) {
    const char* hay = guest_str(t.get_reg(0));
    const char* needle = guest_str(t.get_reg(1));
    t.ret_u32((hay && needle) ? host_to_guest(strcasestr(hay, needle)) : 0);
}
void hle_strsep(GuestThread& t) {
    uint32_t sp_va = t.get_reg(0);
    const char* delim = guest_str(t.get_reg(1));
    if (!sp_va || !delim) { t.ret_u32(0); return; }
    uint32_t s_va = guest_read<uint32_t>(sp_va);
    if (!s_va) { t.ret_u32(0); return; }
    char* s = guest_str_mut(s_va);
    char* tok = strsep(&s, delim);
    guest_write<uint32_t>(sp_va, s ? host_to_guest(s) : 0);
    t.ret_u32(tok ? host_to_guest(tok) : 0);
}
void hle_div(GuestThread& t) {
    int32_t num = static_cast<int32_t>(t.get_reg(0));
    int32_t den = static_cast<int32_t>(t.get_reg(1));
    if (den == 0) { t.ret_s32(0); t.set_reg(1, 0); return; }
    div_t d = std::div(num, den);
    t.set_reg(0, static_cast<uint32_t>(d.quot));
    t.set_reg(1, static_cast<uint32_t>(d.rem));
}
void hle_lstat(GuestThread& t) {
    struct stat st{};
    int r = lstat(guest_str(t.get_reg(0)), &st);
    if (r < 0) set_guest_errno(t, errno);
    else if (t.get_reg(1)) fill_stat32(t.get_reg(1), st);
    t.ret_s32(r);
}
void hle_readlink(GuestThread& t) {
    ssize_t r = readlink(guest_str(t.get_reg(0)), guest_str_mut(t.get_reg(1)), t.get_reg(2));
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(static_cast<int32_t>(r));
}
void hle_truncate(GuestThread& t) {
    int r = truncate(guest_str(t.get_reg(0)), static_cast<off_t>(static_cast<int32_t>(t.get_reg(1))));
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_flock(GuestThread& t) {
    int r = flock(static_cast<int>(t.get_reg(0)), static_cast<int>(t.get_reg(1)));
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_utime(GuestThread& t) {
    const char* path = guest_str(t.get_reg(0));
    uint32_t times_va = t.get_reg(1);
    int r = -1;
    if (times_va) {
        struct utimbuf ub{static_cast<time_t>(guest_read<int32_t>(times_va)),
                          static_cast<time_t>(guest_read<int32_t>(times_va + 4))};
        r = utime(path, &ub);
    } else {
        r = utime(path, nullptr);
    }
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_fgetpos(GuestThread& t) {
    FILE* f = guest_to_file(t.get_reg(0));
    uint32_t pos_va = t.get_reg(1);
    if (!f || !pos_va) { set_guest_errno(t, EINVAL); t.ret_s32(-1); return; }
    long p = std::ftell(f);
    if (p < 0) { set_guest_errno(t, errno); t.ret_s32(-1); return; }
    guest_write<int32_t>(pos_va, static_cast<int32_t>(p));
    t.ret_s32(0);
}
void hle_fsetpos(GuestThread& t) {
    FILE* f = guest_to_file(t.get_reg(0));
    uint32_t pos_va = t.get_reg(1);
    if (!f || !pos_va) { set_guest_errno(t, EINVAL); t.ret_s32(-1); return; }
    int32_t p = guest_read<int32_t>(pos_va);
    int r = std::fseek(f, p, SEEK_SET);
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}

// C++ ABI static local guards (ARM EABI: guard is 32-bit, byte 0 == 1 means initialized)
std::mutex g_cxa_guard_mtx;
void hle_cxa_guard_acquire(GuestThread& t) {
    uint32_t g_va = t.get_reg(0);
    if (!g_va) { t.ret_s32(0); return; }
    std::lock_guard<std::mutex> lock(g_cxa_guard_mtx);
    uint8_t b = guest_read<uint8_t>(g_va);
    t.ret_s32((b == 0) ? 1 : 0);
}
void hle_cxa_guard_release(GuestThread& t) {
    uint32_t g_va = t.get_reg(0);
    if (g_va) {
        std::lock_guard<std::mutex> lock(g_cxa_guard_mtx);
        guest_write<uint32_t>(g_va, 1u);
    }
}
void hle_cxa_guard_abort(GuestThread&) {}

void hle_fpclassifyf(GuestThread& t) {
    t.ret_s32(std::fpclassify(u2f(t.get_reg(0))));
}
void hle_iswalpha(GuestThread& t) { t.ret_s32(std::iswalpha(static_cast<wint_t>(t.get_reg(0)))); }
void hle_iswcntrl(GuestThread& t) { t.ret_s32(std::iswcntrl(static_cast<wint_t>(t.get_reg(0)))); }
void hle_iswdigit(GuestThread& t) { t.ret_s32(std::iswdigit(static_cast<wint_t>(t.get_reg(0)))); }
void hle_iswlower(GuestThread& t) { t.ret_s32(std::iswlower(static_cast<wint_t>(t.get_reg(0)))); }
void hle_iswprint(GuestThread& t) { t.ret_s32(std::iswprint(static_cast<wint_t>(t.get_reg(0)))); }
void hle_iswpunct(GuestThread& t) { t.ret_s32(std::iswpunct(static_cast<wint_t>(t.get_reg(0)))); }
void hle_iswspace(GuestThread& t) { t.ret_s32(std::iswspace(static_cast<wint_t>(t.get_reg(0)))); }
void hle_iswupper(GuestThread& t) { t.ret_s32(std::iswupper(static_cast<wint_t>(t.get_reg(0)))); }
void hle_iswxdigit(GuestThread& t) { t.ret_s32(std::iswxdigit(static_cast<wint_t>(t.get_reg(0)))); }
void hle_wcsncpy(GuestThread& t) {
    wchar_t* dst = static_cast<wchar_t*>(guest_to_host(t.get_reg(0)));
    const wchar_t* src = static_cast<const wchar_t*>(guest_to_host_const(t.get_reg(1)));
    uint32_t n = t.get_reg(2);
    if (dst && src) std::wcsncpy(dst, src, n);
    t.ret_u32(t.get_reg(0));
}

void hle_inet_aton(GuestThread& t) {
    struct in_addr addr{};
    int r = inet_aton(guest_str(t.get_reg(0)), &addr);
    if (r != 0 && t.get_reg(1)) guest_write<uint32_t>(t.get_reg(1), addr.s_addr);
    t.ret_s32(r);
}
void hle_inet_pton(GuestThread& t) {
    int af = static_cast<int>(t.get_reg(0));
    const char* src = guest_str(t.get_reg(1));
    void* dst = guest_to_host(t.get_reg(2));
    int r = (src && dst) ? inet_pton(af, src, dst) : -1;
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_inet_ntop(GuestThread& t) {
    int af = static_cast<int>(t.get_reg(0));
    const void* src = guest_to_host_const(t.get_reg(1));
    char* dst = guest_str_mut(t.get_reg(2));
    socklen_t sz = static_cast<socklen_t>(t.get_reg(3));
    const char* r = (src && dst) ? inet_ntop(af, src, dst, sz) : nullptr;
    if (!r) set_guest_errno(t, errno);
    t.ret_u32(r ? t.get_reg(2) : 0);
}
void hle_gai_strerror(GuestThread& t) {
    t.ret_u32(guest_intern_string(gai_strerror(static_cast<int>(t.get_reg(0)))));
}
void hle_gethostbyaddr(GuestThread& t) {
    t.ret_u32(0);
}
void hle_get_h_errno(GuestThread& t) {
    static thread_local uint32_t tl_h_errno_va = 0;
    if (!tl_h_errno_va) tl_h_errno_va = guest_alloc_hle_data(4, 4);
    t.ret_u32(tl_h_errno_va);
}

void hle_uname(GuestThread& t) {
    uint32_t va = t.get_reg(0);
    if (!va) { set_guest_errno(t, EFAULT); t.ret_s32(-1); return; }
    struct utsname u{};
    int r = uname(&u);
    if (r == 0) {
        std::snprintf(u.machine, sizeof(u.machine), "armv7l");
        std::memcpy(guest_to_host(va), &u, sizeof(u));
    } else {
        set_guest_errno(t, errno);
    }
    t.ret_s32(r);
}
void hle_clock_getres(GuestThread& t) {
    struct timespec ts{};
    int r = clock_getres(static_cast<clockid_t>(t.get_reg(0)), &ts);
    if (r == 0 && t.get_reg(1)) {
        BionicTimespec32 g{static_cast<int32_t>(ts.tv_sec), static_cast<int32_t>(ts.tv_nsec)};
        guest_write(t.get_reg(1), g);
    } else if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_getrusage(GuestThread& t) {
    struct rusage ru{};
    int r = getrusage(static_cast<int>(t.get_reg(0)), &ru);
    uint32_t va = t.get_reg(1);
    if (r == 0 && va) {
        struct Rusage32 {
            int32_t utime_s, utime_u, stime_s, stime_u;
            int32_t rest[14];
        } g{};
        g.utime_s = static_cast<int32_t>(ru.ru_utime.tv_sec);
        g.utime_u = static_cast<int32_t>(ru.ru_utime.tv_usec);
        g.stime_s = static_cast<int32_t>(ru.ru_stime.tv_sec);
        g.stime_u = static_cast<int32_t>(ru.ru_stime.tv_usec);
        g.rest[0] = static_cast<int32_t>(ru.ru_maxrss);
        g.rest[3] = static_cast<int32_t>(ru.ru_minflt);
        g.rest[4] = static_cast<int32_t>(ru.ru_majflt);
        g.rest[12] = static_cast<int32_t>(ru.ru_nvcsw);
        g.rest[13] = static_cast<int32_t>(ru.ru_nivcsw);
        guest_write(va, g);
    } else if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_getpriority(GuestThread& t) {
    errno = 0;
    int r = getpriority(static_cast<int>(t.get_reg(0)), t.get_reg(1));
    if (r == -1 && errno != 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_setpriority(GuestThread& t) {
    int r = setpriority(static_cast<int>(t.get_reg(0)), t.get_reg(1), static_cast<int>(t.get_reg(2)));
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_getdtablesize(GuestThread& t) { t.ret_s32(1024); }
void hle_isatty(GuestThread& t) { t.ret_s32(isatty(static_cast<int>(t.get_reg(0)))); }
void hle_prctl(GuestThread& t) {
    int opt = static_cast<int>(t.get_reg(0));
    unsigned long a2 = t.get_reg(1);
    if (opt == 15 /* PR_SET_NAME */) {
        a2 = reinterpret_cast<unsigned long>(guest_str(t.get_reg(1)));
    } else if (opt == 16 /* PR_GET_NAME */) {
        a2 = reinterpret_cast<unsigned long>(guest_to_host(t.get_reg(1)));
    }
    int r = prctl(opt, a2, t.get_reg(2), t.get_reg(3), 0);
    if (r < 0) set_guest_errno(t, errno);
    t.ret_s32(r);
}
void hle_sched_get_priority_max(GuestThread& t) { t.ret_s32(sched_get_priority_max(static_cast<int>(t.get_reg(0)))); }
void hle_getpwnam(GuestThread& t) { t.ret_u32(0); }
void hle_getgrgid(GuestThread& t) { t.ret_u32(0); }
void hle_getgrnam(GuestThread& t) { t.ret_u32(0); }
void hle_getresuid(GuestThread& t) {
    uid_t r = 0, e = 0, s = 0;
    int rc = getresuid(&r, &e, &s);
    if (rc == 0) {
        if (t.get_reg(0)) guest_write<uint32_t>(t.get_reg(0), r);
        if (t.get_reg(1)) guest_write<uint32_t>(t.get_reg(1), e);
        if (t.get_reg(2)) guest_write<uint32_t>(t.get_reg(2), s);
    }
    t.ret_s32(rc);
}
void hle_setresuid(GuestThread& t) { t.ret_s32(0); }
void hle_setitimer(GuestThread& t) { t.ret_s32(0); }
void hle_fork(GuestThread& t) { set_guest_errno(t, ENOSYS); t.ret_s32(-1); }
void hle_execv(GuestThread& t) { set_guest_errno(t, ENOSYS); t.ret_s32(-1); }
void hle_execve(GuestThread& t) { set_guest_errno(t, ENOSYS); t.ret_s32(-1); }
void hle_waitpid(GuestThread& t) { set_guest_errno(t, ECHILD); t.ret_s32(-1); }

// Pthread stack attributes for Boehm GC
std::unordered_map<uint32_t, std::pair<uint32_t, uint32_t>> g_attr_stack_map;
void hle_pthread_getattr_np(GuestThread& t) {
    uint32_t tid = t.get_reg(0);
    uint32_t attr_va = t.get_reg(1);
    if (!attr_va) { t.ret_s32(EINVAL); return; }
    GuestThread* target = find_guest_thread_by_tid(tid);
    if (!target) target = &t;
    uint32_t base = target->stack_base();
    uint32_t size = (target->stack_top() > base) ? (target->stack_top() - base) : (2u * 1024u * 1024u);
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        g_attr_stack_map[attr_va] = {base, size};
    }
    t.ret_s32(0);
}
void hle_pthread_attr_getstack(GuestThread& t) {
    uint32_t attr_va = t.get_reg(0);
    uint32_t addr_out = t.get_reg(1);
    uint32_t size_out = t.get_reg(2);
    uint32_t base = t.stack_base();
    uint32_t size = (t.stack_top() > base) ? (t.stack_top() - base) : (2u * 1024u * 1024u);
    {
        std::lock_guard<std::mutex> lock(g_pt_mutex);
        auto it = g_attr_stack_map.find(attr_va);
        if (it != g_attr_stack_map.end()) {
            base = it->second.first;
            size = it->second.second;
        }
    }
    if (addr_out) guest_write<uint32_t>(addr_out, base);
    if (size_out) guest_write<uint32_t>(size_out, size);
    t.ret_s32(0);
}
void hle_pthread_cleanup_push(GuestThread&) {}
void hle_pthread_cleanup_pop(GuestThread& t) {
    int exec = static_cast<int>(t.get_reg(1));
    uint32_t buf = t.get_reg(0);
    if (exec && buf) {
        uint32_t fn = guest_read<uint32_t>(buf + 4);
        uint32_t arg = guest_read<uint32_t>(buf + 8);
        if (fn) {
            uint32_t regs[4] = {arg, 0, 0, 0};
            t.CallGuest(fn, regs);
        }
    }
}

// Bionic SHA1 (BSD/NetBSD SHA1_CTX: state[5], count[2], buffer[64])
namespace sha1_impl {
static inline uint32_t rol32(uint32_t v, int bits) { return (v << bits) | (v >> (32 - bits)); }
static void transform(uint32_t state[5], const uint8_t buffer[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; ++i) {
        w[i] = (uint32_t(buffer[i * 4]) << 24) | (uint32_t(buffer[i * 4 + 1]) << 16) |
               (uint32_t(buffer[i * 4 + 2]) << 8) | uint32_t(buffer[i * 4 + 3]);
    }
    for (int i = 16; i < 80; ++i) w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (int i = 0; i < 80; ++i) {
        uint32_t f = 0, k = 0;
        if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
        uint32_t temp = rol32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol32(b, 30); b = a; a = temp;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}
struct Ctx { uint32_t state[5]; uint32_t count[2]; uint8_t buffer[64]; };
static void update(Ctx* ctx, const uint8_t* data, uint32_t len) {
    uint32_t j = (ctx->count[0] >> 3) & 63u;
    if ((ctx->count[0] += len << 3) < (len << 3)) ctx->count[1]++;
    ctx->count[1] += (len >> 29);
    uint32_t i = 0;
    if ((j + len) > 63u) {
        std::memcpy(&ctx->buffer[j], data, (i = 64u - j));
        transform(ctx->state, ctx->buffer);
        for (; i + 63u < len; i += 64u) transform(ctx->state, &data[i]);
        j = 0;
    }
    std::memcpy(&ctx->buffer[j], &data[i], len - i);
}
} // namespace sha1_impl

void hle_SHA1Init(GuestThread& t) {
    auto* ctx = static_cast<sha1_impl::Ctx*>(guest_to_host(t.get_reg(0)));
    if (!ctx) return;
    ctx->state[0] = 0x67452301u; ctx->state[1] = 0xEFCDAB89u;
    ctx->state[2] = 0x98BADCFEu; ctx->state[3] = 0x10325476u; ctx->state[4] = 0xC3D2E1F0u;
    ctx->count[0] = ctx->count[1] = 0;
}
void hle_SHA1Update(GuestThread& t) {
    auto* ctx = static_cast<sha1_impl::Ctx*>(guest_to_host(t.get_reg(0)));
    const auto* data = static_cast<const uint8_t*>(guest_to_host_const(t.get_reg(1)));
    uint32_t len = t.get_reg(2);
    if (ctx && data && len) sha1_impl::update(ctx, data, len);
}
void hle_SHA1Final(GuestThread& t) {
    uint8_t* digest = static_cast<uint8_t*>(guest_to_host(t.get_reg(0)));
    auto* ctx = static_cast<sha1_impl::Ctx*>(guest_to_host(t.get_reg(1)));
    if (!digest || !ctx) return;
    uint8_t finalcount[8];
    for (int i = 0; i < 8; ++i) {
        finalcount[i] = static_cast<uint8_t>((ctx->count[(i >= 4 ? 0 : 1)] >> ((3 - (i & 3)) * 8)) & 255u);
    }
    uint8_t c = 0x80;
    sha1_impl::update(ctx, &c, 1);
    uint8_t zero = 0;
    while ((ctx->count[0] & 504u) != 448u) sha1_impl::update(ctx, &zero, 1);
    sha1_impl::update(ctx, finalcount, 8);
    for (int i = 0; i < 20; ++i) {
        digest[i] = static_cast<uint8_t>((ctx->state[i >> 2] >> ((3 - (i & 3)) * 8)) & 255u);
    }
}

} // namespace

void register_hle_libc() {
    // Static data symbols
    uint32_t guard_va = guest_alloc_hle_data(4, 4);
    guest_write<uint32_t>(guard_va, 0xDEADBEEFu);
    register_hle_data_symbol("__stack_chk_guard", guard_va);

    uint32_t pagesz_va = guest_alloc_hle_data(4, 4);
    guest_write<uint32_t>(pagesz_va, 4096u);
    register_hle_data_symbol("__page_size", pagesz_va);

    uint32_t env_va = guest_alloc_hle_data(4, 4);
    guest_write<uint32_t>(env_va, 0u);
    register_hle_data_symbol("environ", env_va);

    uint32_t dso_va = guest_alloc_hle_data(4, 4);
    guest_write<uint32_t>(dso_va, 0u);
    register_hle_data_symbol("__dso_handle", dso_va);

    tzset();
    uint32_t tz_va = guest_alloc_hle_data(4, 4);
    guest_write<int32_t>(tz_va, static_cast<int32_t>(::timezone));
    register_hle_data_symbol("timezone", tz_va);

    uint32_t tzname_va = guest_alloc_hle_data(8, 4);
    guest_write<uint32_t>(tzname_va, guest_intern_string(::tzname[0] ? ::tzname[0] : "UTC"));
    guest_write<uint32_t>(tzname_va + 4, guest_intern_string(::tzname[1] ? ::tzname[1] : "UTC"));
    register_hle_data_symbol("tzname", tzname_va);

    g_sF_va = guest_alloc_hle_data(BIONIC_FILE_SIZE * 3, 8);
    for (int i = 0; i < 3; ++i) {
        guest_write<int16_t>(g_sF_va + i * BIONIC_FILE_SIZE + 14, static_cast<int16_t>(i));
    }
    register_hle_data_symbol("__sF", g_sF_va);

    // BSD _ctype_ / _tolower_tab_ / _toupper_tab_ in Bionic32 are POINTERS to the tables!
    uint32_t ctype_va = guest_alloc_hle_data(257, 4);
    uint8_t* ct = reinterpret_cast<uint8_t*>(guest_to_host(ctype_va));
    for (int i = 0; i < 256; ++i) {
        uint8_t f = 0;
        if (i >= 'A' && i <= 'Z') f |= 0x01; // _U
        if (i >= 'a' && i <= 'z') f |= 0x02; // _L
        if (i >= '0' && i <= '9') f |= 0x04; // _N
        if (i == ' ' || (i >= '\t' && i <= '\r')) f |= 0x08; // _S
        if (std::ispunct(i)) f |= 0x10; // _P
        if (std::iscntrl(i)) f |= 0x20; // _C
        if ((i >= '0' && i <= '9') || (i >= 'a' && i <= 'f') || (i >= 'A' && i <= 'F')) f |= 0x40; // _X
        if (i == ' ') f |= 0x80; // _B
        ct[i + 1] = f;
    }
    uint32_t ctype_ptr_va = guest_alloc_hle_data(4, 4);
    guest_write<uint32_t>(ctype_ptr_va, ctype_va);
    register_hle_data_symbol("_ctype_", ctype_ptr_va);

    uint32_t tolo_va = guest_alloc_hle_data(257 * 2, 4);
    uint32_t toup_va = guest_alloc_hle_data(257 * 2, 4);
    int16_t* tl = reinterpret_cast<int16_t*>(guest_to_host(tolo_va));
    int16_t* tu = reinterpret_cast<int16_t*>(guest_to_host(toup_va));
    tl[0] = -1; tu[0] = -1;
    for (int i = 0; i < 256; ++i) {
        tl[i + 1] = static_cast<int16_t>(std::tolower(i));
        tu[i + 1] = static_cast<int16_t>(std::toupper(i));
    }
    uint32_t tolo_ptr_va = guest_alloc_hle_data(4, 4);
    uint32_t toup_ptr_va = guest_alloc_hle_data(4, 4);
    guest_write<uint32_t>(tolo_ptr_va, tolo_va);
    guest_write<uint32_t>(toup_ptr_va, toup_va);
    register_hle_data_symbol("_tolower_tab_", tolo_ptr_va);
    register_hle_data_symbol("_toupper_tab_", toup_ptr_va);

#define REG(name) register_hle_function(#name, hle_##name)
    REG(malloc); REG(calloc); REG(realloc); REG(free); REG(strdup);
    REG(memalign); REG(posix_memalign); REG(mallinfo);
    register_hle_function("_Znwj", hle_cxx_new);
    register_hle_function("_Znaj", hle_cxx_new);
    register_hle_function("_ZdlPv", hle_cxx_delete);
    register_hle_function("_ZdaPv", hle_cxx_delete);
    register_hle_function("__cxa_pure_virtual", hle_cxa_pure_virtual);
    register_hle_function("__aeabi_atexit", hle_cxa_atexit);
    register_hle_function("__cxa_guard_acquire", hle_cxa_guard_acquire);
    register_hle_function("__cxa_guard_release", hle_cxa_guard_release);
    register_hle_function("__cxa_guard_abort", hle_cxa_guard_abort);

    REG(mmap); REG(munmap); REG(mremap); REG(mlock); REG(munlock); REG(mprotect); REG(madvise);
    REG(memcpy); REG(memmove); REG(memset); REG(memchr); REG(memmem); REG(memcmp);
    register_hle_function("__aeabi_memcpy", hle_memcpy);
    register_hle_function("__aeabi_memcpy4", hle_memcpy);
    register_hle_function("__aeabi_memcpy8", hle_memcpy);
    register_hle_function("__aeabi_memmove", hle_memmove);
    register_hle_function("__aeabi_memmove4", hle_memmove);
    register_hle_function("__aeabi_memmove8", hle_memmove);
    register_hle_function("__aeabi_memset", hle_aeabi_memset);
    register_hle_function("__aeabi_memset4", hle_aeabi_memset);
    register_hle_function("__aeabi_memset8", hle_aeabi_memset);
    register_hle_function("__aeabi_memclr", hle_aeabi_memclr);
    register_hle_function("__aeabi_memclr4", hle_aeabi_memclr);
    register_hle_function("__aeabi_memclr8", hle_aeabi_memclr);
    REG(strlen); REG(strcpy); REG(strncpy); REG(strlcpy); REG(strcat); REG(strncat); REG(strlcat);
    REG(strspn); REG(strcspn);
    REG(strcmp); REG(strncmp); REG(strcasecmp); REG(strncasecmp);
    REG(strchr); REG(strrchr); REG(strstr); REG(strcasestr); REG(strpbrk); REG(strcoll); REG(strxfrm);
    REG(strtok); REG(strtok_r); REG(strsep); REG(strndup); REG(strerror); REG(strerror_r);
    REG(atoi); REG(atol); REG(strtol); REG(strtoul); REG(strtoll); REG(strtoull); REG(strtod); REG(wcstol); REG(div);
    REG(isalnum); REG(isalpha); REG(isgraph); REG(islower); REG(isprint);
    REG(isspace); REG(isupper); REG(isxdigit); REG(tolower); REG(toupper);
    REG(iswctype); REG(wctype); REG(towlower); REG(towupper);
    REG(iswalpha); REG(iswcntrl); REG(iswdigit); REG(iswlower); REG(iswprint);
    REG(iswpunct); REG(iswspace); REG(iswupper); REG(iswxdigit);
    REG(btowc); REG(wctob); REG(mbrtowc); REG(wcrtomb); REG(mbstowcs);
    REG(wcscmp); REG(wcscoll); REG(wcscpy); REG(wcsncpy); REG(wcslen); REG(wcsxfrm); REG(wcsftime);
    REG(wmemchr); REG(wmemcmp); REG(wmemcpy); REG(wmemmove); REG(wmemset);

    REG(vsnprintf); REG(snprintf); REG(vsprintf); REG(sprintf);
    REG(vfprintf); REG(fprintf); REG(printf); REG(vprintf); REG(vasprintf); REG(swprintf); REG(sscanf); REG(fscanf);
    register_hle_function("__android_log_write", hle_android_log_write);
    register_hle_function("__android_log_print", hle_android_log_print);
    register_hle_function("__android_log_vprint", hle_android_log_vprint);

    REG(fopen); REG(fdopen); REG(freopen); REG(tmpfile); REG(tmpnam); REG(popen); REG(pclose); REG(fclose);
    register_hle_function("fopen64", hle_fopen);
    REG(fread); REG(fwrite); REG(fseek); REG(fseeko); REG(ftell); REG(ftello); REG(rewind);
    REG(fgetpos); REG(fsetpos);
    REG(fflush); REG(feof); REG(ferror); REG(fileno); REG(clearerr); REG(fgets); REG(fputc); REG(fputs);
    REG(getc); REG(putc); REG(putchar); REG(puts); REG(ungetc);
    REG(getwc); REG(putwc); REG(ungetwc); REG(setvbuf); REG(perror);
    register_hle_function("__swbuf", hle_swbuf);

    REG(open); REG(close); REG(read); REG(write); REG(writev); REG(pread); REG(dup); REG(dup2);
    register_hle_function("open64", hle_open);
    REG(lseek); REG(fcntl); REG(ioctl); REG(fsync); REG(ftruncate); REG(truncate); REG(flock);
    REG(access); REG(chmod); REG(fchmod); REG(fchown); REG(unlink); REG(remove);
    REG(rename); REG(mkdir); REG(rmdir); REG(chdir); REG(getcwd); REG(umask); REG(utimes); REG(utime); REG(isatty);
    REG(pipe); REG(poll); REG(select); REG(epoll_create); REG(epoll_ctl); REG(epoll_wait);
    REG(stat); REG(fstat); REG(lstat); REG(readlink); REG(statfs); REG(opendir); REG(readdir); REG(closedir); REG(mkstemp);

    REG(time); REG(gettimeofday); REG(clock); REG(clock_gettime); REG(clock_getres); REG(difftime);
    REG(mktime); REG(gmtime); REG(gmtime_r); REG(localtime); REG(localtime_r);
    REG(asctime); REG(strftime); REG(strptime); REG(tzset); REG(times); REG(setitimer);
    REG(nanosleep); REG(usleep); REG(sleep);

    REG(getenv); REG(setenv); REG(unsetenv); REG(setlocale); REG(uname);
    REG(getpid); REG(gettid); REG(getuid); REG(geteuid); REG(getgid); REG(getegid);
    REG(getresuid); REG(setresuid); REG(getpwnam); REG(getgrgid); REG(getgrnam);
    REG(getpwuid); REG(getrusage); REG(getpriority); REG(setpriority); REG(getdtablesize);
    REG(sysconf); REG(syslog); REG(syscall); REG(prctl); REG(ptrace); REG(system);
    REG(fork); REG(execv); REG(execve); REG(waitpid);

    REG(socket); REG(bind); REG(listen); REG(accept); REG(connect); REG(shutdown);
    REG(send); REG(sendto); REG(sendmsg); REG(sendfile);
    REG(recv); REG(recvfrom); REG(recvmsg);
    REG(getsockopt); REG(setsockopt); REG(getsockname); REG(getpeername);
    REG(getaddrinfo); REG(freeaddrinfo); REG(gai_strerror); REG(gethostbyname); REG(gethostbyaddr); REG(gethostname);
    register_hle_function("__get_h_errno", hle_get_h_errno);
    REG(inet_addr); REG(inet_ntoa); REG(inet_aton); REG(inet_pton); REG(inet_ntop);

    REG(acos); REG(acosf); REG(asin); REG(asinf); REG(atan); REG(atanf); REG(atan2); REG(atan2f);
    REG(ceil); REG(ceilf); REG(cos); REG(cosf); REG(cosh); REG(coshf); REG(exp); REG(expf);
    REG(exp2); REG(exp2f); REG(fabsf); REG(floor); REG(floorf); REG(fmod); REG(fmodf);
    REG(frexp); REG(frexpf); REG(ldexp); REG(ldexpf);
    REG(log); REG(log2); REG(log2f); REG(log10); REG(log10f); REG(logf);
    REG(modf); REG(modff); REG(pow); REG(powf); REG(rint); REG(rintf); REG(round); REG(roundf);
    REG(sin); REG(sinf); REG(sinh); REG(sinhf); REG(sqrt); REG(sqrtf);
    REG(tan); REG(tanf); REG(tanh); REG(tanhf); REG(trunc); REG(truncf);
    REG(hypot); REG(hypotf); REG(cbrt); REG(cbrtf);
    REG(isnan); REG(isinf); REG(isfinite);
    register_hle_function("__isnan", hle_isnan);
    register_hle_function("__isnanl", hle_isnan);
    register_hle_function("__isnanf", hle_isnanf);
    register_hle_function("__isinf", hle_isinf);
    register_hle_function("__isinfl", hle_isinf);
    register_hle_function("__isinff", hle_isinff);
    register_hle_function("__isfinite", hle_isfinite);
    register_hle_function("__isfinitef", hle_isfinitef);
    register_hle_function("__fpclassifyf", hle_fpclassifyf);

    register_hle_function("__aeabi_idiv", hle_aeabi_idiv);
    register_hle_function("__aeabi_uidiv", hle_aeabi_uidiv);
    register_hle_function("__aeabi_idivmod", hle_aeabi_idivmod);
    register_hle_function("__aeabi_uidivmod", hle_aeabi_uidivmod);
    register_hle_function("__aeabi_ldivmod", hle_aeabi_ldivmod);
    register_hle_function("__aeabi_uldivmod", hle_aeabi_uldivmod);
    register_hle_function("__aeabi_f2d", hle_aeabi_f2d);
    register_hle_function("__aeabi_d2f", hle_aeabi_d2f);
    register_hle_function("__aeabi_i2d", hle_aeabi_i2d);
    register_hle_function("__aeabi_ui2d", hle_aeabi_ui2d);
    register_hle_function("__aeabi_l2d", hle_aeabi_l2d);
    register_hle_function("__aeabi_ul2d", hle_aeabi_ul2d);
    register_hle_function("__aeabi_d2iz", hle_aeabi_d2iz);
    register_hle_function("__aeabi_d2uiz", hle_aeabi_d2uiz);
    register_hle_function("__aeabi_d2lz", hle_aeabi_d2lz);
    register_hle_function("__aeabi_d2ulz", hle_aeabi_d2ulz);
    register_hle_function("__aeabi_i2f", hle_aeabi_i2f);
    register_hle_function("__aeabi_ui2f", hle_aeabi_ui2f);
    register_hle_function("__aeabi_l2f", hle_aeabi_l2f);
    register_hle_function("__aeabi_ul2f", hle_aeabi_ul2f);
    register_hle_function("__aeabi_f2iz", hle_aeabi_f2iz);
    register_hle_function("__aeabi_f2uiz", hle_aeabi_f2uiz);
    register_hle_function("__aeabi_f2lz", hle_aeabi_f2lz);
    register_hle_function("__aeabi_f2ulz", hle_aeabi_f2ulz);
    register_hle_function("__aeabi_dadd", hle_aeabi_dadd);
    register_hle_function("__aeabi_dsub", hle_aeabi_dsub);
    register_hle_function("__aeabi_drsub", hle_aeabi_drsub);
    register_hle_function("__aeabi_dmul", hle_aeabi_dmul);
    register_hle_function("__aeabi_ddiv", hle_aeabi_ddiv);
    register_hle_function("__aeabi_dcmpeq", hle_aeabi_dcmpeq);
    register_hle_function("__aeabi_dcmplt", hle_aeabi_dcmplt);
    register_hle_function("__aeabi_dcmple", hle_aeabi_dcmple);
    register_hle_function("__aeabi_dcmpge", hle_aeabi_dcmpge);
    register_hle_function("__aeabi_dcmpgt", hle_aeabi_dcmpgt);
    register_hle_function("__aeabi_dcmpun", hle_aeabi_dcmpun);
    register_hle_function("__aeabi_fadd", hle_aeabi_fadd);
    register_hle_function("__aeabi_fsub", hle_aeabi_fsub);
    register_hle_function("__aeabi_frsub", hle_aeabi_frsub);
    register_hle_function("__aeabi_fmul", hle_aeabi_fmul);
    register_hle_function("__aeabi_fdiv", hle_aeabi_fdiv);
    register_hle_function("__aeabi_fcmpeq", hle_aeabi_fcmpeq);
    register_hle_function("__aeabi_fcmplt", hle_aeabi_fcmplt);
    register_hle_function("__aeabi_fcmple", hle_aeabi_fcmple);
    register_hle_function("__aeabi_fcmpge", hle_aeabi_fcmpge);
    register_hle_function("__aeabi_fcmpgt", hle_aeabi_fcmpgt);
    register_hle_function("__aeabi_fcmpun", hle_aeabi_fcmpun);

    REG(abort); REG(exit); register_hle_function("_exit", hle_exit);
    REG(raise); REG(bsd_signal); REG(sigaction); REG(sigprocmask); REG(sigsuspend); REG(kill); REG(tkill);
    REG(setjmp); REG(longjmp);
    register_hle_function("sigsetjmp", hle_setjmp);
    register_hle_function("siglongjmp", hle_longjmp);
    register_hle_function("atexit", hle_cxa_atexit);
    REG(SHA1Init); REG(SHA1Update); REG(SHA1Final);
    register_hle_function("__assert2", hle_assert2);
    register_hle_function("__errno", hle_errno);
    register_hle_function("__stack_chk_fail", hle_stack_chk_fail);
    register_hle_function("__cxa_atexit", hle_cxa_atexit);
    register_hle_function("__cxa_finalize", hle_cxa_finalize);
    register_hle_function("__gnu_Unwind_Find_exidx", hle_gnu_Unwind_Find_exidx);

    REG(dlopen); REG(dlsym); REG(dlclose); REG(dlerror);
    REG(lrand48); REG(srand48); REG(qsort); REG(bsearch); REG(getauxval);

    REG(pthread_mutexattr_init); REG(pthread_mutexattr_destroy); REG(pthread_mutexattr_settype);
    REG(pthread_mutex_init); REG(pthread_mutex_destroy); REG(pthread_mutex_lock);
    REG(pthread_mutex_trylock); REG(pthread_mutex_unlock);
    REG(pthread_condattr_init); REG(pthread_condattr_destroy); REG(pthread_condattr_setclock);
    REG(pthread_cond_init); REG(pthread_cond_destroy); REG(pthread_cond_signal);
    REG(pthread_cond_broadcast); REG(pthread_cond_wait); REG(pthread_cond_timedwait);
    REG(pthread_attr_init); REG(pthread_attr_destroy); REG(pthread_attr_getdetachstate);
    REG(pthread_attr_setdetachstate); REG(pthread_attr_setstacksize); REG(pthread_attr_getstack);
    REG(pthread_getattr_np);
    REG(pthread_attr_setschedpolicy); REG(pthread_attr_setschedparam);
    REG(pthread_create); REG(pthread_join); REG(pthread_detach); REG(pthread_exit);
    REG(pthread_self); REG(pthread_equal); REG(pthread_once); REG(pthread_setname_np);
    REG(pthread_kill); REG(pthread_sigmask);
    register_hle_function("__pthread_cleanup_push", hle_pthread_cleanup_push);
    register_hle_function("__pthread_cleanup_pop", hle_pthread_cleanup_pop);
    REG(pthread_key_create); REG(pthread_key_delete); REG(pthread_getspecific); REG(pthread_setspecific);
    REG(pthread_getschedparam); REG(pthread_setschedparam);
    REG(sched_get_priority_min); REG(sched_get_priority_max); REG(sched_yield);
    REG(sem_init); REG(sem_destroy); REG(sem_wait); REG(sem_trywait); REG(sem_timedwait);
    REG(sem_post); REG(sem_getvalue);
#undef REG
}

} // namespace tinydroid32
