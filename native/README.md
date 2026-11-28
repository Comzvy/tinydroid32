# TinyDroid32 Native Core (`native/`)

C++20 ARM32-on-ARM64 emulation runtime built around Dynarmic's A32 JIT.

## Modules

| File | Responsibility |
| :--- | :--- |
| `guest_mem.h/.cpp` | 4 GB flat guest address space (`fastmem`), out-of-band host-metadata heap allocator (`malloc`/`calloc`/`realloc`/`memalign`/`free`), ARM32 kuser helpers (`0xFFFF0Fxx`), and HLE thunk/string interning. |
| `cpu_thread.h/.cpp` | Per-thread Dynarmic A32 JIT instance, `ExclusiveMonitor`, thread-safe JIT cache invalidation (`__ARM_NR_cacheflush`), raw ARM32 `svc #0` + HLE trampoline dispatch, cooperative guest signals, and crash backtrace reporting. |
| `elf32_loader.h/.cpp` | ARM32 `ET_DYN` ELF loader (`PT_LOAD`, `PT_ARM_EXIDX`, `DT_HASH` + `DT_GNU_HASH`, `DT_NEEDED` recursive loading, `DT_REL`/`DT_JMPREL`, `DT_INIT_ARRAY`) and ZIP/APK `libz.so` extraction. |
| `hle_libc.cpp` | Bionic32 HLE (`libc`, `libm`, `pthread`, POSIX semaphores `sem_*`, ARM32 EABI `__aeabi_*` helpers, `struct __sFILE` `_file`/`_flags` sync, synthetic ARMv7/NEON `/proc/cpuinfo` & `getauxval`, `mprotect`, C++ ABI guards, `SHA1*`, cooperative signals, `errno`, `fcntl`, `stat`/`dirent`, `socket`/`getaddrinfo`, `setjmp`/`longjmp`, `dlopen`/`dlsym`). |
| `hle_gles.cpp` | Hardware EGL 1.4 + context-aware OpenGL ES 1.1/2.0/3.0 pass-through with per-context capability/string caching, OES FBO aliases, PBO-safe pixel pointers, and shadow-mapped `glMapBufferOES` / `glMapBufferRange`. |
| `hle_opensles.cpp` | Hardware OpenSL ES pass-through (`slCreateEngine` + thread-safe COM thunks for `SLObjectItf`, `SLEngineItf`, `SLPlayItf`, `SLRecordItf`, `SLVolumeItf`, `SLAndroidSimpleBufferQueueItf`, `SLAndroidConfigurationItf`, and `SL_IID_*` symbol export). |
| `hle_android.cpp` | Android NDK HLE (`libandroid.so` `ANativeWindow_*` / `AAssetManager_*` / `AAsset_*` and `libjnigraphics.so` `AndroidBitmap_*` with 32-bit shadow pixel buffers). |
| `hle_zlib.cpp` | 32-bit `z_stream` <-> host `libz.so` pass-through (`inflate*`, `deflate*`, `crc32`, `adler32`). |
| `jni_bridge.h/.cpp` | Bidirectional 32<->64 `JavaVM`/`JNIEnv` proxy, generation-tagged handle table with scoped local-ref frames, AAPCS varargs `float`->`double` promotion unboxing, and `RegisterNatives` reflection binder for `Java_*` exports. |
| `jni_trampoline.cpp` | Runtime ARM64 machine-code trampolines translating host `JNIEnv` calls into guest ARM32 AAPCS calls. |
| `shim_arm64.c` | Universal ~9.3 KB ARM64 `JNI_OnLoad` shim patched per-library via `TINYDROID32_LIBNAME_SLOT`. |
| `tinydroid32_jni.cpp` | Host JNI entry point (`TinyDroidNative.runSelfTest()`) for the manager app. |
| `selftest.cpp` | Standalone headless CLI test runner for JIT, `GuestHeap`, kuser helpers, and optional APK ELF32 loading. |

## Build Scripts

- `build_deps.sh` — Clones and builds `azahar-emu/dynarmic` static libraries (`BUILD_ROOT`, `DYN_BUILD`, `DYNARMIC_REF`, `JOBS` overridable via environment).
- `build_native.sh` — Compiles `libtinydroid32.so`, `shim_arm64.so`, and `tinydroid32_selftest` into `$BUILD_ROOT/out` with 16 KB ELF page alignment (`-Wl,-z,max-page-size=16384`).
