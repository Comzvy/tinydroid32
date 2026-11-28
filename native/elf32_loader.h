#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace tinydroid32 {

struct ExidxEntry {
    uint32_t exidx_va;
    int32_t  count;
};

struct LoadedElf {
    std::string name;
    uint32_t base_addr = 0;
    uint32_t load_size = 0;
    uint32_t exidx_va = 0;
    int32_t  exidx_count = 0;
    uint32_t init_va = 0;
    uint32_t init_array_va = 0;
    uint32_t init_array_sz = 0;
    uint32_t jni_onload_va = 0;
    bool initialized = false;
};

// Initialize crash symbol lookup hook in cpu_thread
void init_elf_loader();

// Load an ELF32 ARM shared library from a memory buffer
LoadedElf* load_elf32_from_memory(const std::string& name, const uint8_t* data, size_t size);

// Load an ELF32 ARM shared library from an APK's assets/tinydroid32/{armeabi-v7a,armeabi}/<name>
// or from a filesystem path
LoadedElf* load_elf32_by_name(const std::string& name_or_path, bool silent_if_missing = false);

// Optional APK override for headless testing (e.g. selftest)
void set_elf_apk_override(const std::string& apk_path, const std::string& abi_prefix);

// List entries in a ZIP/APK archive matching a given prefix
std::vector<std::string> list_zip_entries(const std::string& zip_path, const std::string& prefix);

// Find an exported symbol across all loaded ELFs
uint32_t find_guest_symbol(const char* name);

// Find nearest ELF symbol for crash diagnostics
std::string describe_guest_address(uint32_t addr);

// Find ARM EXIDX table for a given PC
uint32_t find_exidx_for_pc(uint32_t pc, int32_t* out_count);

// List all Java_* exports from a loaded ELF (or all ELFs if nullptr)
struct GuestExport {
    std::string name;
    uint32_t va;
};
std::vector<GuestExport> list_guest_java_exports(const LoadedElf* elf = nullptr);

// Extract a file from a ZIP/APK archive into memory (using libz.so)
bool read_file_from_zip(const std::string& zip_path, const std::string& entry_name,
                        std::vector<uint8_t>& out_data);

// Find the running APK path via /proc/self/maps
std::string find_current_apk_path();

} // namespace tinydroid32
