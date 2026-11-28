#!/usr/bin/env bash
set -euo pipefail

BUILD_ROOT="${BUILD_ROOT:-$HOME/tmp/tinydroid32-build}"
DYN_DIR="$BUILD_ROOT/deps/dynarmic"
DYN_BUILD="${DYN_BUILD:-$BUILD_ROOT/dynarmic-build}"
DYNARMIC_REF="${DYNARMIC_REF:-a46601580d5512d324104f985b5f0209dc980ddc}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"

mkdir -p "$BUILD_ROOT/deps" "$DYN_BUILD"

if [ ! -d "$DYN_DIR/.git" ]; then
  echo "=== Cloning azahar-emu/dynarmic ==="
  GIT_TERMINAL_PROMPT=0 git -c credential.helper= clone --recursive https://github.com/azahar-emu/dynarmic.git "$DYN_DIR"
fi

echo "=== Checking out dynarmic @ $DYNARMIC_REF ==="
git -C "$DYN_DIR" checkout "$DYNARMIC_REF"
GIT_TERMINAL_PROMPT=0 git -C "$DYN_DIR" -c credential.helper= submodule update --init --recursive

CMAKE_MAKE_ARGS=()
if [ -n "${PREFIX:-}" ] && [ -x "$PREFIX/bin/sh" ] && [ -x "$PREFIX/bin/make" ]; then
  MAKE_WRAP="$BUILD_ROOT/make_wrap.sh"
  cat > "$MAKE_WRAP" <<EOF
#!/usr/bin/env sh
exec "$PREFIX/bin/make" SHELL="$PREFIX/bin/sh" "\$@"
EOF
  chmod +x "$MAKE_WRAP"
  CMAKE_MAKE_ARGS+=("-DCMAKE_MAKE_PROGRAM=$MAKE_WRAP")
fi

echo "=== Configuring Dynarmic (A32 static) ==="
cmake -S "$DYN_DIR" -B "$DYN_BUILD" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER="${CC:-clang}" \
  -DCMAKE_CXX_COMPILER="${CXX:-clang++}" \
  -DCMAKE_CXX_FLAGS="-march=armv8-a -include cstdlib" \
  -DBUILD_SHARED_LIBS=OFF \
  -DDYNARMIC_FRONTENDS=A32 \
  -DDYNARMIC_TESTS=OFF \
  -DDYNARMIC_USE_BUNDLED_EXTERNALS=ON \
  -DDYNARMIC_USE_PRECOMPILED_HEADERS=OFF \
  -DDYNARMIC_FATAL_ERRORS=OFF \
  "${CMAKE_MAKE_ARGS[@]}"

echo "=== Building Dynarmic ($JOBS jobs) ==="
cmake --build "$DYN_BUILD" -j"$JOBS"
echo "Dynarmic build complete in $DYN_BUILD"
