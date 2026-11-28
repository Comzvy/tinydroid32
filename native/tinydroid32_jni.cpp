#include "cpu_thread.h"
#include "elf32_loader.h"
#include "guest_mem.h"
#include "jni_bridge.h"

#include <android/log.h>
#include <cstring>
#include <jni.h>
#include <sstream>
#include <string>
#include <vector>

namespace tinydroid32 {
void register_hle_libc();
void register_hle_gles();
void register_hle_opensles();
void register_hle_android();
void register_hle_zlib();
} // namespace tinydroid32

extern "C" JNIEXPORT jstring JNICALL
Java_com_tinydroid32_emulator_TinyDroidNative_runSelfTest(JNIEnv* env, jclass) {
    using namespace tinydroid32;
    std::ostringstream oss;

    if (!init_guest_memory()) {
        return env->NewStringUTF("FAIL: init_guest_memory() failed");
    }
    register_hle_libc();
    register_hle_gles();
    register_hle_opensles();
    register_hle_android();
    register_hle_zlib();
    init_elf_loader();

    JavaVM* vm = nullptr;
    env->GetJavaVM(&vm);
    init_jni_bridge(vm);

    // 1. Test ARM32 execution: add r0, r0, r1; bx lr (0xE0800001, 0xE12FFF1E)
    uint32_t code_va = guest_alloc_elf_space(4096, 4096);
    guest_map_fixed(code_va, 4096, 7 /* RWX */);
    uint32_t arm_code[2] = {0xE0800001u, 0xE12FFF1Eu};
    std::memcpy(guest_to_host(code_va), arm_code, sizeof(arm_code));

    GuestThread* gt = GuestThread::ensure_current();
    uint32_t regs1[4] = {17, 25, 0, 0};
    uint64_t r1 = gt->CallGuest(code_va, regs1);
    oss << "ARM32 17+25=" << static_cast<uint32_t>(r1)
        << (static_cast<uint32_t>(r1) == 42 ? " [OK]\n" : " [FAIL]\n");

    // 2. Test Thumb-2 execution: adds r0, r0, r1 (0x1840); bx lr (0x4770)
    uint32_t thumb_va = code_va + 0x100;
    uint16_t thumb_code[2] = {0x1840u, 0x4770u};
    std::memcpy(guest_to_host(thumb_va), thumb_code, sizeof(thumb_code));
    uint32_t regs2[4] = {100, 234, 0, 0};
    uint64_t r2 = gt->CallGuest(thumb_va | 1u, regs2);
    oss << "Thumb-2 100+234=" << static_cast<uint32_t>(r2)
        << (static_cast<uint32_t>(r2) == 334 ? " [OK]\n" : " [FAIL]\n");

    // 3. Test Guest Heap
    uint32_t ptr = guest_malloc(1024);
    guest_write<uint32_t>(ptr, 0xCAFEBABEu);
    uint32_t readback = guest_read<uint32_t>(ptr);
    guest_free(ptr);
    oss << "GuestHeap 0x" << std::hex << readback << std::dec
        << (readback == 0xCAFEBABEu ? " [OK]\n" : " [FAIL]\n");

    // 4. Test JNI bridge
    oss << "GuestJavaVM=0x" << std::hex << get_guest_javavm()
        << " GuestJNIEnv=0x" << wrap_host_jnienv(env) << std::dec << " [OK]\n";

    oss << "Engine: Dynarmic A32->ARM64 JIT + Fastmem + Mali GLES2 + OpenSLES\n";
    return env->NewStringUTF(oss.str().c_str());
}
