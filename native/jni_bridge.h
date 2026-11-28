#pragma once

#include <cstdint>
#include <jni.h>
#include <string>

namespace tinydroid32 {

struct LoadedElf;

// Initialize JNI bridge (allocates 32-bit JavaVM and JNIEnv vtables)
void init_jni_bridge(JavaVM* host_vm);

// Wrap a host JNIEnv* / JavaVM* into 32-bit guest pointers
uint32_t get_guest_javavm();
uint32_t wrap_host_jnienv(JNIEnv* env);
JNIEnv*  get_current_host_jnienv();

// Wrap/unwrap jobject handles between 64-bit host and 32-bit guest
uint32_t wrap_jobject(JNIEnv* env, jobject obj);         // local ref (auto-freed on frame pop)
uint32_t wrap_jobject_global(JNIEnv* env, jobject obj);  // global ref (persists until DeleteGlobalRef)
jobject  unwrap_jobject(uint32_t handle);
void     push_jni_local_frame();
void     pop_jni_local_frame(JNIEnv* env, uint32_t keep_handle = 0);

// Emit an ARM64 JIT trampoline for a guest ARM32 JNI function
struct JniMethodDesc {
    uint32_t guest_fn_va;
    std::string sig;
    bool is_static;
};
void* create_jni_trampoline(uint32_t guest_fn_va, const char* sig, bool is_static);

// Auto-bind all Java_* exports from `elf` onto Java classes via RegisterNatives
int bind_guest_java_exports(JNIEnv* env, LoadedElf* elf);

// Entry point called by shim_arm64.so's JNI_OnLoad
extern "C" jint tinydroid32_shim_onload(JavaVM* vm, const char* lib_name);

} // namespace tinydroid32
