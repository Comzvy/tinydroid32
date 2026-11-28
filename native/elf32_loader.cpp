#include "elf32_loader.h"

#include "cpu_thread.h"
#include "guest_mem.h"

#include <android/log.h>
#include <algorithm>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <fstream>
#include <mutex>
#include <sstream>
#include <sys/mman.h>
#include <unordered_map>
#include <unordered_set>
#include <zlib.h>

#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "TinyDroid32", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "TinyDroid32", __VA_ARGS__)
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "TinyDroid32", __VA_ARGS__)

namespace tinydroid32 {

// Provided by hle_libc.cpp
uint32_t find_hle_data_symbol(const char* name);

namespace {

struct ElfInternal {
    LoadedElf info;
    std::vector<GuestExport> exports;
    struct SymEntry {
        std::string name;
        uint32_t va;
        uint32_t size;
    };
    std::vector<SymEntry> sorted_syms;
};

std::mutex g_elf_mutex;
std::vector<std::unique_ptr<ElfInternal>> g_loaded_elfs;
std::unordered_set<std::string> g_loading_names;
std::string g_apk_override_path;
std::string g_apk_override_prefix;

struct LoadingGuard {
    std::string key;
    bool active = false;
    explicit LoadingGuard(const std::string& k) : key(k) {
        if (!key.empty()) {
            std::lock_guard<std::mutex> lock(g_elf_mutex);
            active = g_loading_names.insert(key).second;
        }
    }
    ~LoadingGuard() {
        if (active) {
            std::lock_guard<std::mutex> lock(g_elf_mutex);
            g_loading_names.erase(key);
        }
    }
};

std::string crash_lookup_impl(uint32_t addr) {
    std::lock_guard<std::mutex> lock(g_elf_mutex);
    for (const auto& e : g_loaded_elfs) {
        if (addr >= e->info.base_addr && addr < e->info.base_addr + e->info.load_size) {
            const ElfInternal::SymEntry* best = nullptr;
            for (const auto& s : e->sorted_syms) {
                if (s.va <= addr) best = &s;
                else break;
            }
            std::ostringstream oss;
            oss << e->info.name << "+0x" << std::hex << (addr - e->info.base_addr);
            if (best) {
                oss << " [" << best->name << "+0x" << (addr - best->va) << "]";
            }
            return oss.str();
        }
    }
    if (addr >= GUEST_HLE_THUNK_BASE && addr < GUEST_HLE_THUNK_BASE + GUEST_HLE_THUNK_SIZE) {
        return "HLE_THUNK";
    }
    return "";
}

std::unordered_map<uint32_t, std::string> g_unresolved_names;

void unresolved_stub_handler(GuestThread& t) {
    uint32_t pc = t.get_pc();
    uint32_t lr = t.get_lr();
    std::string sym_name;
    {
        std::lock_guard<std::mutex> lock(g_elf_mutex);
        auto it = g_unresolved_names.find(pc);
        if (it != g_unresolved_names.end()) sym_name = it->second;
    }
    LOGE("UNRESOLVED HLE SYMBOL CALLED: '%s' PC=0x%08x LR=0x%08x (%s)",
         sym_name.empty() ? "?" : sym_name.c_str(), pc, lr, describe_guest_address(lr).c_str());
    t.ret_u32(0);
}

uint32_t get_unresolved_stub(const char* name) {
    std::string key = std::string("__unresolved__:") + name;
    uint32_t va = register_hle_function(key.c_str(), unresolved_stub_handler);
    {
        std::lock_guard<std::mutex> lock(g_elf_mutex);
        g_unresolved_names[va] = name ? name : "";
    }
    return va;
}

} // namespace

void init_elf_loader() {
    set_crash_symbol_lookup(crash_lookup_impl);
}

std::string describe_guest_address(uint32_t addr) {
    return crash_lookup_impl(addr);
}

uint32_t find_exidx_for_pc(uint32_t pc, int32_t* out_count) {
    std::lock_guard<std::mutex> lock(g_elf_mutex);
    for (const auto& e : g_loaded_elfs) {
        if (pc >= e->info.base_addr && pc < e->info.base_addr + e->info.load_size) {
            if (out_count) *out_count = e->info.exidx_count;
            return e->info.exidx_va;
        }
    }
    if (out_count) *out_count = 0;
    return 0;
}

uint32_t find_guest_symbol(const char* name) {
    if (!name) return 0;
    std::lock_guard<std::mutex> lock(g_elf_mutex);
    for (const auto& e : g_loaded_elfs) {
        for (const auto& ex : e->exports) {
            if (ex.name == name) return ex.va;
        }
    }
    return 0;
}

std::vector<GuestExport> list_guest_java_exports(const LoadedElf* elf) {
    std::lock_guard<std::mutex> lock(g_elf_mutex);
    std::vector<GuestExport> out;
    for (const auto& e : g_loaded_elfs) {
        if (elf && &e->info != elf) continue;
        for (const auto& ex : e->exports) {
            if (ex.name.rfind("Java_", 0) == 0) {
                out.push_back(ex);
            }
        }
    }
    return out;
}

LoadedElf* load_elf32_from_memory(const std::string& name, const uint8_t* data, size_t size) {
    if (!data || size < sizeof(Elf32_Ehdr)) {
        LOGE("ELF32 %s: buffer too small", name.c_str());
        return nullptr;
    }

    {
        std::lock_guard<std::mutex> lock(g_elf_mutex);
        for (const auto& e : g_loaded_elfs) {
            if (e->info.name == name) return &e->info;
        }
    }

    const Elf32_Ehdr* ehdr = reinterpret_cast<const Elf32_Ehdr*>(data);
    if (std::memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr->e_ident[EI_CLASS] != ELFCLASS32 ||
        ehdr->e_machine != EM_ARM) {
        LOGE("ELF32 %s: invalid ARM32 ELF header", name.c_str());
        return nullptr;
    }

    const Elf32_Phdr* phdrs = reinterpret_cast<const Elf32_Phdr*>(data + ehdr->e_phoff);
    uint32_t min_vaddr = 0xFFFFFFFFu;
    uint32_t max_vaddr = 0;
    for (int i = 0; i < ehdr->e_phnum; ++i) {
        if (phdrs[i].p_type == PT_LOAD) {
            uint32_t start = phdrs[i].p_vaddr & ~4095u;
            uint32_t end = (phdrs[i].p_vaddr + phdrs[i].p_memsz + 4095u) & ~4095u;
            if (start < min_vaddr) min_vaddr = start;
            if (end > max_vaddr) max_vaddr = end;
        }
    }
    if (min_vaddr >= max_vaddr) {
        LOGE("ELF32 %s: no PT_LOAD segments", name.c_str());
        return nullptr;
    }

    uint32_t total_size = max_vaddr - min_vaddr;
    uint32_t base_addr = guest_alloc_elf_space(total_size, 4096);
    if (!base_addr) {
        LOGE("ELF32 %s: out of ELF VA space (need %u bytes)", name.c_str(), total_size);
        return nullptr;
    }
    if (!guest_map_fixed(base_addr, total_size, PROT_READ | PROT_WRITE | PROT_EXEC)) {
        LOGE("ELF32 %s: mmap failed", name.c_str());
        return nullptr;
    }
    uint32_t load_bias = base_addr - min_vaddr;

    auto internal = std::make_unique<ElfInternal>();
    internal->info.name = name;
    internal->info.base_addr = base_addr;
    internal->info.load_size = total_size;

    const Elf32_Dyn* dyn = nullptr;
    for (int i = 0; i < ehdr->e_phnum; ++i) {
        const auto& ph = phdrs[i];
        if (ph.p_type == PT_LOAD) {
            if (ph.p_filesz > 0) {
                if ((ph.p_vaddr & 4095u) == (ph.p_offset & 4095u)) {
                    uint32_t page_vaddr  = ph.p_vaddr & ~4095u;
                    uint32_t page_offset = ph.p_offset & ~4095u;
                    uint32_t map_end     = (ph.p_offset + ph.p_filesz + 4095u) & ~4095u;
                    if (map_end > size) map_end = static_cast<uint32_t>(size);
                    if (map_end > page_offset) {
                        uint32_t copy_len = map_end - page_offset;
                        if (page_vaddr + copy_len > max_vaddr) {
                            copy_len = max_vaddr - page_vaddr;
                        }
                        std::memcpy(g_guest_base + load_bias + page_vaddr,
                                    data + page_offset, copy_len);
                    }
                } else if (ph.p_offset + ph.p_filesz <= size) {
                    std::memcpy(g_guest_base + load_bias + ph.p_vaddr,
                                data + ph.p_offset, ph.p_filesz);
                }
            }
            if (ph.p_memsz > ph.p_filesz) {
                std::memset(g_guest_base + load_bias + ph.p_vaddr + ph.p_filesz, 0,
                            ph.p_memsz - ph.p_filesz);
            }
        } else if (ph.p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const Elf32_Dyn*>(g_guest_base + load_bias + ph.p_vaddr);
        } else if (ph.p_type == 0x70000001u /* PT_ARM_EXIDX */) {
            internal->info.exidx_va = load_bias + ph.p_vaddr;
            internal->info.exidx_count = static_cast<int32_t>(ph.p_memsz / 8);
        }
    }

    if (!dyn) {
        LOGE("ELF32 %s: missing PT_DYNAMIC", name.c_str());
        return nullptr;
    }

    const Elf32_Sym* symtab = nullptr;
    const char* strtab = nullptr;
    uint32_t strsz = 0;
    const Elf32_Rel* rel = nullptr;
    uint32_t relsz = 0;
    const Elf32_Rel* jmprel = nullptr;
    uint32_t pltrelsz = 0;
    uint32_t sym_count = 0;
    uint32_t hash_va = 0;
    uint32_t gnu_hash_va = 0;
    std::vector<uint32_t> needed_offsets;

    for (const Elf32_Dyn* d = dyn; d->d_tag != DT_NULL; ++d) {
        switch (d->d_tag) {
            case DT_NEEDED: needed_offsets.push_back(d->d_un.d_val); break;
            case DT_SYMTAB: symtab = reinterpret_cast<const Elf32_Sym*>(g_guest_base + load_bias + d->d_un.d_ptr); break;
            case DT_STRTAB: strtab = reinterpret_cast<const char*>(g_guest_base + load_bias + d->d_un.d_ptr); break;
            case DT_STRSZ: strsz = d->d_un.d_val; break;
            case DT_REL: rel = reinterpret_cast<const Elf32_Rel*>(g_guest_base + load_bias + d->d_un.d_ptr); break;
            case DT_RELSZ: relsz = d->d_un.d_val; break;
            case DT_JMPREL: jmprel = reinterpret_cast<const Elf32_Rel*>(g_guest_base + load_bias + d->d_un.d_ptr); break;
            case DT_PLTRELSZ: pltrelsz = d->d_un.d_val; break;
            case DT_HASH: hash_va = load_bias + d->d_un.d_ptr; break;
            case 0x6ffffef5u /* DT_GNU_HASH */: gnu_hash_va = load_bias + d->d_un.d_ptr; break;
            case DT_INIT: internal->info.init_va = load_bias + d->d_un.d_ptr; break;
            case DT_INIT_ARRAY: internal->info.init_array_va = load_bias + d->d_un.d_ptr; break;
            case DT_INIT_ARRAYSZ: internal->info.init_array_sz = d->d_un.d_val; break;
        }
    }

    if (hash_va) {
        const uint32_t* hash = reinterpret_cast<const uint32_t*>(g_guest_base + hash_va);
        sym_count = hash[1]; // nchain
    } else if (gnu_hash_va) {
        const uint32_t* gh = reinterpret_cast<const uint32_t*>(g_guest_base + gnu_hash_va);
        uint32_t nbuckets = gh[0];
        uint32_t symoffset = gh[1];
        uint32_t bloom_size = gh[2];
        const uint32_t* buckets = gh + 4 + bloom_size;
        const uint32_t* chains = buckets + nbuckets;
        uint32_t max_sym = 0;
        for (uint32_t i = 0; i < nbuckets; ++i) {
            if (buckets[i] > max_sym) max_sym = buckets[i];
        }
        if (max_sym >= symoffset) {
            while ((chains[max_sym - symoffset] & 1u) == 0) {
                ++max_sym;
            }
            sym_count = max_sym + 1;
        } else {
            sym_count = symoffset;
        }
    }

    // Track this library as currently loading to prevent DT_NEEDED cycles
    LoadingGuard loading_guard(name);

    // Load bundled guest DT_NEEDED dependencies (system HLE libs are silently skipped)
    if (strtab && strsz > 0) {
        for (uint32_t off : needed_offsets) {
            if (off < strsz) {
                const char* dep = strtab + off;
                if (dep[0] != '\0') {
                    bool skip = false;
                    {
                        std::lock_guard<std::mutex> lock(g_elf_mutex);
                        if (g_loading_names.count(dep)) skip = true;
                        for (const auto& e : g_loaded_elfs) {
                            if (e->info.name == dep) { skip = true; break; }
                        }
                    }
                    if (!skip) {
                        load_elf32_by_name(dep, /*silent_if_missing=*/true);
                    }
                }
            }
        }
    }

    // Collect exports
    if (symtab && strtab && sym_count > 0) {
        for (uint32_t i = 0; i < sym_count; ++i) {
            const Elf32_Sym& s = symtab[i];
            if (s.st_shndx != SHN_UNDEF && s.st_name < strsz) {
                const char* sname = strtab + s.st_name;
                uint32_t sva = load_bias + s.st_value;
                if (ELF32_ST_BIND(s.st_info) != STB_LOCAL && sname[0] != '\0') {
                    internal->exports.push_back({sname, sva});
                    if (std::strcmp(sname, "JNI_OnLoad") == 0) {
                        internal->info.jni_onload_va = sva;
                    }
                }
                if (ELF32_ST_TYPE(s.st_info) == STT_FUNC && sname[0] != '\0') {
                    internal->sorted_syms.push_back({sname, sva & ~1u, s.st_size});
                }
            }
        }
        std::sort(internal->sorted_syms.begin(), internal->sorted_syms.end(),
                  [](const ElfInternal::SymEntry& a, const ElfInternal::SymEntry& b) {
                      return a.va < b.va;
                  });
    }

    auto resolve_sym = [&](uint32_t sym_idx, const char** out_name) -> uint32_t {
        if (!symtab || !strtab || sym_idx == 0) return 0;
        const Elf32_Sym& s = symtab[sym_idx];
        const char* sname = strtab + s.st_name;
        if (out_name) *out_name = sname;
        if (s.st_shndx != SHN_UNDEF) {
            return load_bias + s.st_value;
        }
        // 1. Search already-loaded guest ELFs
        uint32_t gva = find_guest_symbol(sname);
        if (gva) return gva;
        // 2. Search HLE data symbols
        uint32_t dva = find_hle_data_symbol(sname);
        if (dva) return dva;
        // 3. Search HLE function thunks
        uint32_t fva = find_hle_thunk(sname);
        if (fva) return fva;
        return 0;
    };

    int unresolved_count = 0;
    auto apply_rels = [&](const Elf32_Rel* r_arr, uint32_t bytes) {
        if (!r_arr || bytes == 0) return;
        uint32_t cnt = bytes / sizeof(Elf32_Rel);
        for (uint32_t i = 0; i < cnt; ++i) {
            uint32_t type = ELF32_R_TYPE(r_arr[i].r_info);
            uint32_t sym_idx = ELF32_R_SYM(r_arr[i].r_info);
            uint32_t target_va = load_bias + r_arr[i].r_offset;
            uint32_t* target = reinterpret_cast<uint32_t*>(g_guest_base + target_va);

            if (type == 23 /* R_ARM_RELATIVE */) {
                *target += load_bias;
            } else if (type == 21 /* R_ARM_GLOB_DAT */ || type == 22 /* R_ARM_JUMP_SLOT */) {
                const char* sname = "";
                uint32_t addr = resolve_sym(sym_idx, &sname);
                if (!addr) {
                    if (symtab && ELF32_ST_BIND(symtab[sym_idx].st_info) == STB_WEAK) {
                        addr = 0;
                    } else {
                        LOGE("ELF32 %s: UNRESOLVED symbol '%s'", name.c_str(), sname);
                        ++unresolved_count;
                        addr = get_unresolved_stub(sname);
                    }
                }
                *target = addr;
            } else if (type == 2 /* R_ARM_ABS32 */) {
                const char* sname = "";
                uint32_t addr = resolve_sym(sym_idx, &sname);
                if (!addr && sym_idx != 0) {
                    if (symtab && ELF32_ST_BIND(symtab[sym_idx].st_info) == STB_WEAK) {
                        addr = 0;
                    } else {
                        LOGE("ELF32 %s: UNRESOLVED ABS32 symbol '%s'", name.c_str(), sname);
                        ++unresolved_count;
                        addr = get_unresolved_stub(sname);
                    }
                }
                *target += addr;
            } else if (type != 0) {
                LOGW("ELF32 %s: unhandled reloc type %u", name.c_str(), type);
            }
        }
    };

    apply_rels(rel, relsz);
    apply_rels(jmprel, pltrelsz);

    LoadedElf* ret_ptr = &internal->info;
    {
        std::lock_guard<std::mutex> lock(g_elf_mutex);
        g_loaded_elfs.push_back(std::move(internal));
    }

    LOGI("Loaded ELF32 %s at 0x%08x..0x%08x (exports=%zu, unresolved=%d)",
         name.c_str(), base_addr, base_addr + total_size,
         g_loaded_elfs.back()->exports.size(), unresolved_count);

    // Run DT_INIT and DT_INIT_ARRAY
    GuestThread* gt = GuestThread::ensure_current();
    uint32_t empty_regs[4] = {0, 0, 0, 0};
    if (ret_ptr->init_va) {
        gt->CallGuest(ret_ptr->init_va, empty_regs);
    }
    if (ret_ptr->init_array_va && ret_ptr->init_array_sz) {
        uint32_t count = ret_ptr->init_array_sz / 4;
        const uint32_t* arr = reinterpret_cast<const uint32_t*>(g_guest_base + ret_ptr->init_array_va);
        for (uint32_t i = 0; i < count; ++i) {
            if (arr[i] && arr[i] != 0xFFFFFFFFu) {
                gt->CallGuest(arr[i], empty_regs);
            }
        }
    }
    ret_ptr->initialized = true;
    LOGI("ELF32 %s: DT_INIT_ARRAY completed", name.c_str());
    return ret_ptr;
}

std::vector<std::string> find_candidate_apk_paths() {
    std::vector<std::string> out;
    std::ifstream f("/proc/self/maps");
    std::string line;
    while (std::getline(f, line)) {
        auto pos = line.find(".apk");
        if (pos != std::string::npos) {
            auto space = line.rfind(' ', pos);
            if (space != std::string::npos) {
                std::string path = line.substr(space + 1, pos + 4 - (space + 1));
                if (path.rfind("/system/", 0) == 0 || path.rfind("/vendor/", 0) == 0 ||
                    path.rfind("/apex/", 0) == 0 || path.rfind("/product/", 0) == 0) {
                    continue;
                }
                if (std::find(out.begin(), out.end(), path) == out.end()) {
                    out.push_back(path);
                }
            }
        }
    }
    return out;
}

std::string find_current_apk_path() {
    auto cands = find_candidate_apk_paths();
    return cands.empty() ? "" : cands.front();
}

bool read_file_from_zip(const std::string& zip_path, const std::string& entry_name,
                        std::vector<uint8_t>& out_data) {
    std::ifstream f(zip_path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    size_t fsize = static_cast<size_t>(f.tellg());
    if (fsize < 22) return false;

    size_t tail_sz = std::min<size_t>(fsize, 65536 + 22);
    std::vector<uint8_t> tail(tail_sz);
    f.seekg(fsize - tail_sz);
    f.read(reinterpret_cast<char*>(tail.data()), tail_sz);

    // Find End of Central Directory (0x06054b50)
    int eocd_pos = -1;
    for (int i = static_cast<int>(tail_sz) - 22; i >= 0; --i) {
        if (tail[i] == 0x50 && tail[i + 1] == 0x4b && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
            eocd_pos = i;
            break;
        }
    }
    if (eocd_pos < 0) return false;

    uint32_t cd_size, cd_offset;
    uint16_t entries;
    std::memcpy(&entries, &tail[eocd_pos + 10], 2);
    std::memcpy(&cd_size, &tail[eocd_pos + 12], 4);
    std::memcpy(&cd_offset, &tail[eocd_pos + 16], 4);
    if (cd_offset + cd_size > fsize) return false;

    std::vector<uint8_t> cd(cd_size);
    f.seekg(cd_offset);
    f.read(reinterpret_cast<char*>(cd.data()), cd_size);

    size_t pos = 0;
    for (uint16_t i = 0; i < entries && pos + 46 <= cd_size; ++i) {
        uint32_t sig;
        std::memcpy(&sig, &cd[pos], 4);
        if (sig != 0x02014b50u) break;
        uint16_t method, nlen, elen, clen;
        uint32_t comp_sz, uncomp_sz, lfh_off;
        std::memcpy(&method, &cd[pos + 10], 2);
        std::memcpy(&comp_sz, &cd[pos + 20], 4);
        std::memcpy(&uncomp_sz, &cd[pos + 24], 4);
        std::memcpy(&nlen, &cd[pos + 28], 2);
        std::memcpy(&elen, &cd[pos + 30], 2);
        std::memcpy(&clen, &cd[pos + 32], 2);
        std::memcpy(&lfh_off, &cd[pos + 42], 4);

        std::string ename(reinterpret_cast<const char*>(&cd[pos + 46]), nlen);
        pos += 46 + nlen + elen + clen;

        if (ename == entry_name) {
            uint8_t lfh[30];
            f.seekg(lfh_off);
            f.read(reinterpret_cast<char*>(lfh), 30);
            uint16_t lnlen, lelen;
            std::memcpy(&lnlen, &lfh[26], 2);
            std::memcpy(&lelen, &lfh[28], 2);
            f.seekg(lfh_off + 30 + lnlen + lelen);

            if (method == 0) {
                out_data.resize(uncomp_sz);
                f.read(reinterpret_cast<char*>(out_data.data()), uncomp_sz);
                return static_cast<bool>(f);
            } else if (method == 8) {
                std::vector<uint8_t> comp(comp_sz);
                f.read(reinterpret_cast<char*>(comp.data()), comp_sz);
                out_data.resize(uncomp_sz);
                static void* z_handle = dlopen("libz.so", RTLD_NOW);
                using Init2Fn = int (*)(z_streamp, int, const char*, int);
                using InflateFn = int (*)(z_streamp, int);
                using EndFn = int (*)(z_streamp);
                static auto p_init2 = z_handle ? reinterpret_cast<Init2Fn>(dlsym(z_handle, "inflateInit2_")) : nullptr;
                static auto p_inflate = z_handle ? reinterpret_cast<InflateFn>(dlsym(z_handle, "inflate")) : nullptr;
                static auto p_end = z_handle ? reinterpret_cast<EndFn>(dlsym(z_handle, "inflateEnd")) : nullptr;
                if (!p_init2 || !p_inflate || !p_end) return false;
                z_stream zs{};
                zs.next_in = comp.data();
                zs.avail_in = comp_sz;
                zs.next_out = out_data.data();
                zs.avail_out = uncomp_sz;
                if (p_init2(&zs, -MAX_WBITS, ZLIB_VERSION, sizeof(z_stream)) != Z_OK) return false;
                int rc = p_inflate(&zs, Z_FINISH);
                p_end(&zs);
                return rc == Z_STREAM_END;
            }
            return false;
        }
    }
    return false;
}

void set_elf_apk_override(const std::string& apk_path, const std::string& abi_prefix) {
    std::lock_guard<std::mutex> lock(g_elf_mutex);
    g_apk_override_path = apk_path;
    g_apk_override_prefix = abi_prefix;
}

std::vector<std::string> list_zip_entries(const std::string& zip_path, const std::string& prefix) {
    std::vector<std::string> out;
    std::ifstream f(zip_path, std::ios::binary | std::ios::ate);
    if (!f) return out;
    size_t fsize = static_cast<size_t>(f.tellg());
    if (fsize < 22) return out;

    size_t tail_sz = std::min<size_t>(fsize, 65536 + 22);
    std::vector<uint8_t> tail(tail_sz);
    f.seekg(fsize - tail_sz);
    f.read(reinterpret_cast<char*>(tail.data()), tail_sz);

    int eocd_pos = -1;
    for (int i = static_cast<int>(tail_sz) - 22; i >= 0; --i) {
        if (tail[i] == 0x50 && tail[i + 1] == 0x4b && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
            eocd_pos = i;
            break;
        }
    }
    if (eocd_pos < 0) return out;

    uint32_t cd_size, cd_offset;
    uint16_t entries;
    std::memcpy(&entries, &tail[eocd_pos + 10], 2);
    std::memcpy(&cd_size, &tail[eocd_pos + 12], 4);
    std::memcpy(&cd_offset, &tail[eocd_pos + 16], 4);
    if (cd_offset + cd_size > fsize) return out;

    std::vector<uint8_t> cd(cd_size);
    f.seekg(cd_offset);
    f.read(reinterpret_cast<char*>(cd.data()), cd_size);

    size_t pos = 0;
    for (uint16_t i = 0; i < entries && pos + 46 <= cd_size; ++i) {
        uint32_t sig;
        std::memcpy(&sig, &cd[pos], 4);
        if (sig != 0x02014b50u) break;
        uint16_t nlen, elen, clen;
        std::memcpy(&nlen, &cd[pos + 28], 2);
        std::memcpy(&elen, &cd[pos + 30], 2);
        std::memcpy(&clen, &cd[pos + 32], 2);
        std::string ename(reinterpret_cast<const char*>(&cd[pos + 46]), nlen);
        pos += 46 + nlen + elen + clen;
        if (prefix.empty() || ename.rfind(prefix, 0) == 0) {
            out.push_back(std::move(ename));
        }
    }
    return out;
}

LoadedElf* load_elf32_by_name(const std::string& name_or_path, bool silent_if_missing) {
    auto slash = name_or_path.rfind('/');
    std::string short_name = (slash != std::string::npos) ? name_or_path.substr(slash + 1) : name_or_path;

    // 1. Check if already loaded
    {
        std::lock_guard<std::mutex> lock(g_elf_mutex);
        for (const auto& e : g_loaded_elfs) {
            if (e->info.name == name_or_path || e->info.name == short_name) return &e->info;
        }
    }

    // 2. Try reading from filesystem directly if it's a path (only if it's actually an ARM32 ELF)
    if (slash != std::string::npos) {
        std::ifstream f(name_or_path, std::ios::binary | std::ios::ate);
        if (f) {
            size_t sz = static_cast<size_t>(f.tellg());
            std::vector<uint8_t> buf(sz);
            f.seekg(0);
            f.read(reinterpret_cast<char*>(buf.data()), sz);
            if (buf.size() >= sizeof(Elf32_Ehdr)) {
                const auto* eh = reinterpret_cast<const Elf32_Ehdr*>(buf.data());
                if (std::memcmp(eh->e_ident, ELFMAG, SELFMAG) == 0 &&
                    eh->e_ident[EI_CLASS] == ELFCLASS32 &&
                    eh->e_machine == EM_ARM) {
                    return load_elf32_from_memory(short_name, buf.data(), buf.size());
                }
            }
        }
    }

    // 3. Try optional APK override (for headless CLI testing)
    std::string override_apk, override_prefix;
    {
        std::lock_guard<std::mutex> lock(g_elf_mutex);
        override_apk = g_apk_override_path;
        override_prefix = g_apk_override_prefix;
    }
    if (!override_apk.empty()) {
        std::vector<std::string> prefixes;
        if (!override_prefix.empty()) prefixes.push_back(override_prefix);
        prefixes.push_back("lib/armeabi-v7a/");
        prefixes.push_back("lib/armeabi/");
        prefixes.push_back("assets/tinydroid32/armeabi-v7a/");
        prefixes.push_back("assets/tinydroid32/armeabi/");
        for (const auto& pfx : prefixes) {
            std::vector<uint8_t> buf;
            if (read_file_from_zip(override_apk, pfx + short_name, buf)) {
                return load_elf32_from_memory(short_name, buf.data(), buf.size());
            }
        }
    }

    // 4. Try reading from current APK's assets/tinydroid32/{armeabi-v7a,armeabi}/<short_name>
    std::string entries[2] = {
        "assets/tinydroid32/armeabi-v7a/" + short_name,
        "assets/tinydroid32/armeabi/" + short_name
    };
    for (const auto& apk : find_candidate_apk_paths()) {
        for (const auto& entry : entries) {
            std::vector<uint8_t> buf;
            if (read_file_from_zip(apk, entry, buf)) {
                return load_elf32_from_memory(short_name, buf.data(), buf.size());
            }
        }
    }
    if (!silent_if_missing) {
        LOGE("ELF32 %s: not found on disk or in any mapped APK", name_or_path.c_str());
    }
    return nullptr;
}

} // namespace tinydroid32
