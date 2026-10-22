#!/bin/bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/build.sh [--arch arm64|x86_64|universal] [--output DIR]

Builds the dependencies, libopenvpn and nulopenconnect-helper, and stages a
self-contained SDK for the NulOpenConnect Xcode project:

  DIR/include/libopenvpn.h
  DIR/lib/libopenvpn.a           (OpenSSL and lz4 merged in)
  DIR/bin/nulopenconnect-helper

Defaults: --arch universal --output dist
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
ARCH=universal
OUTPUT="$PROJECT_DIR/dist"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      ARCH="$2"
      shift 2
      ;;
    --output)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      OUTPUT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      exit 2
      ;;
  esac
done

case "$ARCH" in
  universal) ARCHES=(arm64 x86_64) ;;
  arm64|x86_64) ARCHES=("$ARCH") ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 2 ;;
esac

LIBS=()
HELPERS=()
for arch in "${ARCHES[@]}"; do
  "$SCRIPT_DIR/build-deps.sh" --arch "$arch"
  build_dir="$PROJECT_DIR/build/$arch"
  cmake -S "$PROJECT_DIR" -B "$build_dir" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_OSX_ARCHITECTURES="$arch" >/dev/null
  cmake --build "$build_dir" --target libopenvpn nulopenconnect-helper

  deps="$PROJECT_DIR/build/deps/$arch/lib"
  libtool -static -no_warning_for_no_symbols -o "$build_dir/libopenvpn-full.a" \
    "$build_dir/libopenvpn.a" "$deps/libssl.a" "$deps/libcrypto.a" "$deps/liblz4.a"
  LIBS+=("$build_dir/libopenvpn-full.a")
  HELPERS+=("$build_dir/nulopenconnect-helper")
done

rm -rf "$OUTPUT"
mkdir -p "$OUTPUT/include" "$OUTPUT/lib" "$OUTPUT/bin"
cp "$PROJECT_DIR/include/libopenvpn.h" "$OUTPUT/include/"
lipo -create "${LIBS[@]}" -output "$OUTPUT/lib/libopenvpn.a"
lipo -create "${HELPERS[@]}" -output "$OUTPUT/bin/nulopenconnect-helper"
strip -x "$OUTPUT/bin/nulopenconnect-helper"

echo "==> SDK staged in $OUTPUT"
lipo -info "$OUTPUT/lib/libopenvpn.a" "$OUTPUT/bin/nulopenconnect-helper"
