#!/bin/bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/build-deps.sh [--arch arm64|x86_64]

Downloads and builds the static third-party dependencies of libopenvpn:
asio (with the OpenVPN 3 patches applied), lz4, OpenSSL, nlohmann/json and
the lwIP sources used by the proxy mode.

Environment overrides:
  LIBOPENVPN_DEPS_DIR        output root (default: build/deps); files are
                             installed into <root>/<arch>
  LIBOPENVPN_DOWNLOAD_DIR    archive cache (default: build/downloads)
  MACOSX_DEPLOYMENT_TARGET   minimum macOS version (default: 14.0)
  JOBS                       parallel build jobs (default: CPU count)
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OPENVPN3_DIR="$PROJECT_DIR/third_party/openvpn3"
OS="$(uname -s)"
ARCH="$(uname -m)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch)
      [[ $# -ge 2 ]] || { usage >&2; exit 2; }
      ARCH="$2"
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

sha256_of() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d ' ' -f 1
  else
    sha256sum "$1" | cut -d ' ' -f 1
  fi
}

case "$OS" in
  Darwin)
    case "$ARCH" in
      arm64) OPENSSL_TARGET=darwin64-arm64-cc ;;
      x86_64) OPENSSL_TARGET=darwin64-x86_64-cc ;;
      *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 2 ;;
    esac
    export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}"
    JOBS="${JOBS:-$(sysctl -n hw.ncpu)}"
    ARCH_CFLAGS="-arch $ARCH -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET -O2"
    OPENSSL_EXTRA_FLAGS=("-mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET")
    ;;
  Linux)
    case "$ARCH" in
      x86_64) OPENSSL_TARGET=linux-x86_64 ;;
      aarch64|arm64) ARCH=aarch64; OPENSSL_TARGET=linux-aarch64 ;;
      *) echo "Unsupported Linux architecture: $ARCH" >&2; exit 2 ;;
    esac
    JOBS="${JOBS:-$(nproc)}"
    ARCH_CFLAGS="-O2 -fPIC"
    OPENSSL_EXTRA_FLAGS=("-fPIC")
    ;;
  *)
    echo "Unsupported OS: $OS" >&2
    exit 2
    ;;
esac

ASIO_VERSION=asio-1-24-0
ASIO_SHA256=cbcaaba0f66722787b1a7c33afe1befb3a012b5af3ad7da7ff0f6b8c9b7a8a5b
LZ4_VERSION=1.10.0
LZ4_SHA256=537512904744b35e232912055ccf8ec66d768639ff3abe5788d90d792ec5f48b
OPENSSL_VERSION=3.5.9
OPENSSL_SHA256=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
JSON_VERSION=3.12.0
JSON_SHA256=aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63
LWIP_VERSION=2.2.0
LWIP_SHA256=631bead5344605141ab5367dc7913eb81671469d5467c40cdb29701313855afe

DEPS_ROOT="${LIBOPENVPN_DEPS_DIR:-$PROJECT_DIR/build/deps}"
DOWNLOAD_DIR="${LIBOPENVPN_DOWNLOAD_DIR:-$PROJECT_DIR/build/downloads}"
PREFIX="$DEPS_ROOT/$ARCH"
WORK_DIR="$DEPS_ROOT/src-$ARCH"

mkdir -p "$DOWNLOAD_DIR" "$PREFIX/include" "$PREFIX/lib" "$WORK_DIR"

fetch() {
  local url="$1" file="$2" sha="$3"
  local path="$DOWNLOAD_DIR/$file"
  if [[ ! -f "$path" ]] || [[ "$(sha256_of "$path")" != "$sha" ]]; then
    echo "==> Downloading $file"
    rm -f "$path"
    curl -fL --retry 3 -o "$path.part" "$url"
    mv "$path.part" "$path"
  fi
  local actual
  actual="$(sha256_of "$path")"
  if [[ "$actual" != "$sha" ]]; then
    echo "Checksum mismatch for $file: got $actual, expected $sha" >&2
    exit 1
  fi
}

unpack() {
  local file="$1" dir="$2"
  rm -rf "$WORK_DIR/$dir"
  tar -xzf "$DOWNLOAD_DIR/$file" -C "$WORK_DIR"
}

build_asio() {
  local stamp="$PREFIX/.asio-$ASIO_VERSION"
  [[ -f "$stamp" ]] && return
  fetch "https://github.com/chriskohlhoff/asio/archive/$ASIO_VERSION.tar.gz" "$ASIO_VERSION.tar.gz" "$ASIO_SHA256"
  unpack "$ASIO_VERSION.tar.gz" "asio-$ASIO_VERSION"
  echo "==> Patching asio"
  local patch
  for patch in "$OPENVPN3_DIR"/deps/asio/patches/*.patch; do
    # git apply needs to run outside any repository to patch plain files.
    (cd "$WORK_DIR" && git apply --directory "asio-$ASIO_VERSION" --unsafe-paths "$patch")
  done
  rm -rf "$PREFIX/include/asio" "$PREFIX/include/asio.hpp"
  cp -R "$WORK_DIR/asio-$ASIO_VERSION/asio/include/asio" "$WORK_DIR/asio-$ASIO_VERSION/asio/include/asio.hpp" "$PREFIX/include/"
  touch "$stamp"
}

build_lz4() {
  local stamp="$PREFIX/.lz4-$LZ4_VERSION"
  [[ -f "$stamp" ]] && return
  fetch "https://github.com/lz4/lz4/archive/refs/tags/v$LZ4_VERSION.tar.gz" "lz4-$LZ4_VERSION.tar.gz" "$LZ4_SHA256"
  unpack "lz4-$LZ4_VERSION.tar.gz" "lz4-$LZ4_VERSION"
  echo "==> Building lz4 ($ARCH)"
  make -C "$WORK_DIR/lz4-$LZ4_VERSION/lib" -j"$JOBS" liblz4.a CFLAGS="$ARCH_CFLAGS" >/dev/null
  cp "$WORK_DIR/lz4-$LZ4_VERSION/lib/liblz4.a" "$PREFIX/lib/"
  cp "$WORK_DIR/lz4-$LZ4_VERSION/lib/"{lz4.h,lz4hc.h,lz4frame.h} "$PREFIX/include/"
  touch "$stamp"
}

build_openssl() {
  local stamp="$PREFIX/.openssl-$OPENSSL_VERSION"
  [[ -f "$stamp" ]] && return
  fetch "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz" "openssl-$OPENSSL_VERSION.tar.gz" "$OPENSSL_SHA256"
  unpack "openssl-$OPENSSL_VERSION.tar.gz" "openssl-$OPENSSL_VERSION"
  echo "==> Building OpenSSL ($ARCH), this takes a few minutes"
  (
    cd "$WORK_DIR/openssl-$OPENSSL_VERSION"
    ./Configure "$OPENSSL_TARGET" \
      --prefix="$PREFIX" --libdir=lib \
      no-shared no-tests no-docs no-apps no-module no-legacy \
      "${OPENSSL_EXTRA_FLAGS[@]}" >/dev/null
    make -j"$JOBS" build_libs >/dev/null
    make install_dev >/dev/null
  )
  touch "$stamp"
}

install_json() {
  local stamp="$PREFIX/.json-$JSON_VERSION"
  [[ -f "$stamp" ]] && return
  fetch "https://github.com/nlohmann/json/releases/download/v$JSON_VERSION/json.hpp" "json-$JSON_VERSION.hpp" "$JSON_SHA256"
  mkdir -p "$PREFIX/include/nlohmann"
  cp "$DOWNLOAD_DIR/json-$JSON_VERSION.hpp" "$PREFIX/include/nlohmann/json.hpp"
  touch "$stamp"
}

# lwIP is compiled by CMake together with the proxy engine, so only its
# sources are staged here, with the patches in patches/lwip applied.
install_lwip() {
  local stamp="$PREFIX/.lwip-$LWIP_VERSION-$(cat "$PROJECT_DIR"/patches/lwip/*.patch | { command -v shasum >/dev/null 2>&1 && shasum -a 256 || sha256sum; } | cut -c 1-12)"
  [[ -f "$stamp" ]] && return
  fetch "https://github.com/lwip-tcpip/lwip/archive/refs/tags/STABLE-${LWIP_VERSION//./_}_RELEASE.tar.gz" "lwip-$LWIP_VERSION.tar.gz" "$LWIP_SHA256"
  unpack "lwip-$LWIP_VERSION.tar.gz" "lwip-STABLE-${LWIP_VERSION//./_}_RELEASE"
  rm -rf "$PREFIX/lwip"
  mkdir -p "$PREFIX/lwip"
  cp -R "$WORK_DIR/lwip-STABLE-${LWIP_VERSION//./_}_RELEASE/src" "$PREFIX/lwip/src"
  echo "==> Patching lwIP"
  local patch
  for patch in "$PROJECT_DIR"/patches/lwip/*.patch; do
    (cd "$PREFIX/lwip" && patch -p1 --quiet < "$patch")
  done
  rm -f "$PREFIX"/.lwip-*
  touch "$stamp"
}

[[ -f "$OPENVPN3_DIR/client/ovpncli.hpp" ]] || git -C "$PROJECT_DIR" submodule update --init

build_asio
build_lz4
build_openssl
install_json
install_lwip

echo "==> Dependencies ready in $PREFIX"
