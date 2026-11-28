#include <jni.h>

// Universal ARM64 shim template for TinyDroid32.
// ApkBridgeBuilder patches kLibNameSlot in-place with the target 32-bit .so name (e.g. "libgame.so").
__attribute__((visibility("default"), used))
const char kLibNameSlot[128] = "TINYDROID32_LIBNAME_SLOT";

extern jint tinydroid32_shim_onload(JavaVM* vm, const char* lib_name);

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    (void)reserved;
    return tinydroid32_shim_onload(vm, kLibNameSlot);
}
