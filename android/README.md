# TinyDroid32 Android App & APK Bridge (`android/`)

Lightweight (~4.5 MB) Android manager UI and Python CLI tools for converting 32-bit ARM APKs (`armeabi-v7a` or `armeabi`) into 64-bit-ready bridged APKs.

## Components

- `src/com/tinydroid32/emulator/MainActivity.java` — Scans `Downloads/` and `Documents/` for 32-bit-only APKs (skipping APKs that already include `arm64-v8a` libraries), supports `ACTION_OPEN_DOCUMENT` (`Pick APK`), displays native core self-test results, and triggers bridging + installation.
- `src/com/tinydroid32/emulator/ApkBridgeBuilder.java` — On-device APK rewriter: relocates `lib/armeabi-v7a/*.so` (or `lib/armeabi/*.so`, preferring real ARM32 ELFs in `assets/libs/` over Unity 3.x stub loaders) into `assets/tinydroid32/armeabi-v7a/`, bumps `targetSdkVersion` to at least `24` in binary `AndroidManifest.xml` for Android 14+ install compatibility, patches Java `/proc/cpuinfo` VFP/NEON feature checks in `classes*.dex` (needed by Unity 3.x/4.x on ARM64 Linux), injects `libtinydroid32.so`, `libc++_shared.so`, and per-library patched `shim_arm64.so` into `lib/arm64-v8a/` with 16 KB `STORED` alignment, and signs with APK Signature Scheme v2 using a persistent on-device RSA-2048 key (`tinydroid32_key.pk8`).
- `src/com/tinydroid32/emulator/ApkFileProvider.java` — Minimal `ContentProvider` serving built APKs to Android's package installer.
- `src/com/tinydroid32/emulator/TinyDroidNative.java` — JNI wrapper for `libtinydroid32.so`.
- `build.py` — Compiles and signs `TinyDroid32.apk` (`--out`, `--native-out`, `--android-jar`).
- `bridge_apk.py` — CLI counterpart to `ApkBridgeBuilder.java` (`python3 android/bridge_apk.py <input.apk> [output.apk]`).
