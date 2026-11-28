#include "cpu_thread.h"
#include "elf32_loader.h"
#include "guest_mem.h"
#include "jni_bridge.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace tinydroid32 {
void register_hle_libc();
void register_hle_gles();
void register_hle_opensles();
void register_hle_android();
void register_hle_zlib();
} // namespace tinydroid32

int main(int argc, char** argv) {
    using namespace tinydroid32;

    const char* apk_path = (argc > 1) ? argv[1] : nullptr;
    const char* target_lib = (argc > 2) ? argv[2] : nullptr;

    printf("=== TinyDroid32 Headless Self-Test ===\n");
    if (!init_guest_memory()) {
        fprintf(stderr, "FAIL: init_guest_memory\n");
        return 1;
    }
    register_hle_libc();
    register_hle_gles();
    register_hle_opensles();
    register_hle_android();
    register_hle_zlib();
    init_elf_loader();
    init_jni_bridge(nullptr);

    // 1. ARM32 + Thumb-2 JIT micro-test
    uint32_t code_va = guest_alloc_elf_space(4096, 4096);
    guest_map_fixed(code_va, 4096, 7);
    uint32_t arm_code[2] = {0xE0800001u, 0xE12FFF1Eu}; // add r0, r0, r1; bx lr
    std::memcpy(guest_to_host(code_va), arm_code, sizeof(arm_code));
    GuestThread* gt = GuestThread::ensure_current();
    uint32_t regs1[4] = {19, 23, 0, 0};
    uint32_t r1 = static_cast<uint32_t>(gt->CallGuest(code_va, regs1));
    printf("[1] ARM32 19+23 = %u %s\n", r1, (r1 == 42) ? "PASS" : "FAIL");
    if (r1 != 42) return 2;

    uint32_t thumb_va = code_va + 0x100;
    uint16_t thumb_code[2] = {0x1840u, 0x4770u}; // adds r0, r0, r1; bx lr
    std::memcpy(guest_to_host(thumb_va), thumb_code, sizeof(thumb_code));
    uint32_t regs2[4] = {300, 123, 0, 0};
    uint32_t r2 = static_cast<uint32_t>(gt->CallGuest(thumb_va | 1u, regs2));
    printf("[2] Thumb-2 300+123 = %u %s\n", r2, (r2 == 423) ? "PASS" : "FAIL");
    if (r2 != 423) return 3;

    // 2. Out-of-band GuestHeap test (malloc / calloc / realloc / memalign / free)
    uint32_t p = guest_malloc(256);
    guest_write<uint32_t>(p, 0x12345678u);
    uint32_t p2 = guest_realloc(p, 1024);
    uint32_t v = guest_read<uint32_t>(p2);
    uint32_t pc = guest_calloc(16, 4);
    uint32_t z = guest_read<uint32_t>(pc + 12);
    uint32_t pm = guest_memalign(64, 512);
    bool heap_ok = (p != 0) && (p2 != 0) && (v == 0x12345678u) &&
                   (pc != 0) && (z == 0) && (pm != 0) && ((pm & 63u) == 0);
    guest_free(p2);
    guest_free(pc);
    guest_free(pm);
    printf("[3] GuestHeap (malloc/realloc/calloc/memalign/free) %s\n", heap_ok ? "PASS" : "FAIL");
    if (!heap_ok) return 4;

    // 3. ARM32 kuser helpers (0xFFFF0FA0 memory_barrier, 0xFFFF0FE0 get_tls)
    uint32_t empty_regs[4] = {0, 0, 0, 0};
    gt->CallGuest(0xFFFF0FA0u, empty_regs);
    uint32_t tls_val = static_cast<uint32_t>(gt->CallGuest(0xFFFF0FE0u, empty_regs));
    bool kuser_ok = (tls_val == gt->tls_base());
    printf("[4] kuser helpers (tls=0x%08x) %s\n", tls_val, kuser_ok ? "PASS" : "FAIL");
    if (!kuser_ok) return 5;

    // 4. Optional APK ELF32 loading test
    if (apk_path) {
        std::string abi_prefix = "lib/armeabi-v7a/";
        auto entries = list_zip_entries(apk_path, abi_prefix);
        std::vector<std::string> libs;
        for (const auto& e : entries) {
            if (e.size() > 3 && e.compare(e.size() - 3, 3, ".so") == 0) {
                libs.push_back(e.substr(abi_prefix.size()));
            }
        }
        if (libs.empty()) {
            abi_prefix = "lib/armeabi/";
            entries = list_zip_entries(apk_path, abi_prefix);
            for (const auto& e : entries) {
                if (e.size() > 3 && e.compare(e.size() - 3, 3, ".so") == 0) {
                    libs.push_back(e.substr(abi_prefix.size()));
                }
            }
        }
        if (libs.empty()) {
            fprintf(stderr, "FAIL: no 32-bit .so found in %s\n", apk_path);
            return 6;
        }
        set_elf_apk_override(apk_path, abi_prefix);
        printf("[5] Inspecting %s (%s, %zu libs)\n", apk_path, abi_prefix.c_str(), libs.size());

        std::vector<std::string> to_load;
        if (target_lib) {
            to_load.emplace_back(target_lib);
        } else {
            to_load = libs;
        }
        for (const auto& lib_name : to_load) {
            LoadedElf* elf = load_elf32_by_name(lib_name);
            if (!elf) {
                fprintf(stderr, "FAIL: could not load %s\n", lib_name.c_str());
                return 7;
            }
            auto jexports = list_guest_java_exports(elf);
            printf("    Loaded %-28s base=0x%08x JNI_OnLoad=0x%08x Java_*=%zu\n",
                   lib_name.c_str(), elf->base_addr, elf->jni_onload_va, jexports.size());
            if (elf->jni_onload_va) {
                uint32_t jregs[4] = {get_guest_javavm(), 0, 0, 0};
                int32_t jrc = static_cast<int32_t>(gt->CallGuest(elf->jni_onload_va, jregs));
                printf("      JNI_OnLoad returned 0x%x\n", jrc);
            }
        }
    }

    printf("=== ALL SELFTESTS PASSED ===\n");
    return 0;
}
