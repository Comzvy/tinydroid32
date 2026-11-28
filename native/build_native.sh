#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_ROOT="${BUILD_ROOT:-$HOME/tmp/tinydroid32-build}"
DYN_SRC="${DYN_SRC:-$BUILD_ROOT/deps/dynarmic/src}"
DYN_EXT="${DYN_EXT:-$BUILD_ROOT/deps/dynarmic/externals}"
DYN_BUILD="${DYN_BUILD:-$BUILD_ROOT/dynarmic-build}"
OUT_DIR="${OUT_DIR:-$BUILD_ROOT/out}"
CC="${CC:-clang}"
CXX="${CXX:-clang++}"
STRIP="${STRIP:-llvm-strip}"
LIBCXX_SHARED="${LIBCXX_SHARED:-${PREFIX:-/usr}/lib/libc++_shared.so}"

mkdir -p "$OUT_DIR"

LIB_DYNARMIC="$(find "$DYN_BUILD" -name 'libdynarmic.a' 2>/dev/null | head -n1 || true)"
LIB_MCL="$(find "$DYN_BUILD" -name 'libmcl.a' 2>/dev/null | head -n1 || true)"
LIB_FMT="$(find "$DYN_BUILD" -name 'libfmt.a' 2>/dev/null | head -n1 || true)"

if [ -z "$LIB_DYNARMIC" ] || [ -z "$LIB_MCL" ] || [ -z "$LIB_FMT" ]; then
  echo "ERROR: Dynarmic static libraries not found in $DYN_BUILD." >&2
  echo "Run: bash $SCRIPT_DIR/build_deps.sh" >&2
  exit 1
fi

echo "Using static libs:"
echo "  $LIB_DYNARMIC"
echo "  $LIB_MCL"
echo "  $LIB_FMT"

INCLUDES=(
  "-I$SCRIPT_DIR"
  "-I$DYN_SRC"
  "-I$DYN_EXT/fmt/include"
  "-I$DYN_EXT/mcl/include"
  "-I$DYN_EXT/oaknut/include"
  "-I$DYN_EXT/robin-map/include"
)

SRCS=(
  "$SCRIPT_DIR/guest_mem.cpp"
  "$SCRIPT_DIR/cpu_thread.cpp"
  "$SCRIPT_DIR/elf32_loader.cpp"
  "$SCRIPT_DIR/hle_libc.cpp"
  "$SCRIPT_DIR/hle_gles.cpp"
  "$SCRIPT_DIR/hle_opensles.cpp"
  "$SCRIPT_DIR/hle_android.cpp"
  "$SCRIPT_DIR/hle_zlib.cpp"
  "$SCRIPT_DIR/jni_bridge.cpp"
  "$SCRIPT_DIR/jni_trampoline.cpp"
  "$SCRIPT_DIR/tinydroid32_jni.cpp"
)

echo "=== Building libtinydroid32.so ==="
"$CXX" -std=c++20 -O2 -fPIC -shared -march=armv8-a -ffunction-sections -fdata-sections \
  "${INCLUDES[@]}" \
  "${SRCS[@]}" \
  "$LIB_DYNARMIC" "$LIB_MCL" "$LIB_FMT" \
  -llog -ldl -pthread \
  -Wl,--gc-sections -Wl,-z,max-page-size=16384 -Wl,-soname,libtinydroid32.so \
  -o "$OUT_DIR/libtinydroid32.so"

"$STRIP" --strip-unneeded "$OUT_DIR/libtinydroid32.so"

echo "=== Building shim_arm64.so ==="
"$CC" -O2 -fPIC -shared -march=armv8-a \
  "$SCRIPT_DIR/shim_arm64.c" \
  -L"$OUT_DIR" -ltinydroid32 -llog \
  -Wl,-z,max-page-size=16384 \
  -o "$OUT_DIR/shim_arm64.so"

echo "=== Building tinydroid32_selftest ==="
"$CXX" -std=c++20 -O2 -fPIE -march=armv8-a \
  "${INCLUDES[@]}" \
  "$SCRIPT_DIR/selftest.cpp" \
  -L"$OUT_DIR" -ltinydroid32 -Wl,-rpath,"$OUT_DIR" \
  -o "$OUT_DIR/tinydroid32_selftest"

if [ -f "$LIBCXX_SHARED" ]; then
  cp -f "$LIBCXX_SHARED" "$OUT_DIR/libc++_shared.so"
  "$STRIP" --strip-unneeded "$OUT_DIR/libc++_shared.so"
fi

echo "=== Checking DT_NEEDED ==="
readelf -d "$OUT_DIR/libtinydroid32.so" | grep -E "NEEDED|RUNPATH|RPATH|SONAME" || true
readelf -d "$OUT_DIR/shim_arm64.so" | grep -E "NEEDED|RUNPATH|RPATH|SONAME" || true
ls -lh "$OUT_DIR"
