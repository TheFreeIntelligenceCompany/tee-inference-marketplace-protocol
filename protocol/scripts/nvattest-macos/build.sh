#!/bin/bash
# Build nvattest 2.1.0 (NVIDIA/attestation-sdk tag 2026.11.23) as one static arm64 macOS binary.
# Needs Xcode command line tools. Everything else lands in $WORK; no sudo, nothing installed system-wide.
# $WORK must be empty, new, or made by this script: folders in it are deleted.
# Usage: ./build.sh [workdir]      (default ~/tmp/nvattest-mac)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${1:-$HOME/tmp/nvattest-mac}
mkdir -p "$WORK" && cd "$WORK"
WORK=$(pwd)
if [ ! -f .nvattest-build ]; then
  if [ -n "$(ls -A)" ]; then
    echo "error: $WORK is not empty and this script did not make it. Give an empty or new folder." >&2
    exit 1
  fi
  touch .nvattest-build
fi
mkdir -p dl
export CARGO_HOME=$WORK/cargo MACOSX_DEPLOYMENT_TARGET=13.0
SDKROOT=$(xcrun --show-sdk-path); export SDKROOT

gh() { echo "https://codeload.github.com/$1/tar.gz/$2"; }
rel() { echo "https://github.com/$1/releases/download/$2"; }
get() { # file url ; checked against SHA256SUMS
  [ -f "dl/$1" ] && (cd dl && grep "  $1\$" "$HERE/SHA256SUMS" | shasum -a 256 -c - >/dev/null 2>&1) && return 0
  curl -sSfL --retry 5 -o "dl/$1" "$2"
  (cd dl && grep "  $1\$" "$HERE/SHA256SUMS" | shasum -a 256 -c -)
}
R=https://static.rust-lang.org/dist/2026-12-24
for c in rustc cargo rust-std; do get $c.tar.xz $R/$c-1.101.0-aarch64-apple-darwin.tar.xz; done
get cmake.tar.gz   "$(rel Kitware/CMake v3.31.8)/cmake-3.31.8-macos-universal.tar.gz"
get sdk.tar.gz     "$(gh NVIDIA/attestation-sdk refs/tags/2026.11.23)"
get cli11.tar.gz   "$(gh CLIUtils/CLI11 refs/tags/v2.6.1)"
get corrosion.tar.gz "$(gh corrosion-rs/corrosion refs/tags/v0.6.1)"
get regorus.tar.gz "$(gh microsoft/regorus refs/tags/regorus-v0.4.0)"
get jwt-cpp.tar.gz "$(gh Thalhammer/jwt-cpp refs/tags/v0.7.1)"
get json.tar.gz    "$(gh nlohmann/json refs/tags/v3.12.0)"
get fmt.tar.gz     "$(gh fmtlib/fmt refs/tags/10.2.1)"
get spdlog.tar.gz  "$(gh gabime/spdlog refs/tags/v1.14.1)"
get zcbor.tar.gz   "$(gh NordicSemiconductor/zcbor bd28ef9fc2abe154cb420c232910a1a9f8258114)"
get pkgconf.tar.xz https://distfiles.ariadne.space/pkgconf/pkgconf-2.3.0.tar.xz
get openssl-3.6.4.tar.gz   "$(rel openssl/openssl openssl-3.6.4)/openssl-3.6.4.tar.gz"
get libxml2-2.15.4.tar.xz  https://download.gnome.org/sources/libxml2/2.15/libxml2-2.15.4.tar.xz
get xmlsec1-1.2.39.tar.gz  "$(rel lsh123/xmlsec xmlsec-1_2_39)/xmlsec1-1.2.39.tar.gz"
get curl-8.22.0.tar.gz     "$(rel curl/curl curl-8_22_0)/curl-8.22.0.tar.gz"

rm -rf src deps cmake rust build x
unpack() { mkdir -p "$2" && tar xf "dl/$1" -C "$2" --strip-components=1; }
unpack sdk.tar.gz src
unpack cmake.tar.gz cmake
for c in rustc cargo rust-std; do unpack $c.tar.xz x/$c; x/$c/install.sh --prefix="$WORK/rust" --disable-ldconfig >/dev/null; done
rm -rf x
FC=()
for d in cli11 corrosion regorus jwt-cpp json fmt spdlog zcbor; do
  unpack $d.tar.gz deps/$d
  FC+=("-DFETCHCONTENT_SOURCE_DIR_$(echo $d | tr a-z A-Z)=$WORK/deps/$d")
done
patch -p1 -d src < "$HERE/macos.patch"
cp "$HERE/Cargo.lock" deps/regorus/bindings/ffi/Cargo.lock
# ExternalProject skips its download when the file is already there with the right hash.
for p in openssl:openssl-3.6.4.tar.gz libxml2:libxml2-2.15.4.tar.xz xmlsec:xmlsec1-1.2.39.tar.gz curl:curl-8.22.0.tar.gz; do
  d=build/nv-attestation-sdk-build/${p%:*}_external-prefix/src
  mkdir -p $d && cp dl/${p#*:} $d/
done

export PATH="$WORK/rust/bin:$WORK/cmake/CMake.app/Contents/bin:/usr/bin:/bin:/usr/sbin:/sbin"
# libxml2's configure insists on pkg-config, which macOS does not ship.
unpack pkgconf.tar.xz deps/pkgconf
(cd deps/pkgconf && ./configure --prefix="$WORK/pkgconf" --disable-shared && make -j8 && make install) >pkgconf.log 2>&1
export PKG_CONFIG=$WORK/pkgconf/bin/pkgconf PKG_CONFIG_LIBDIR=$SDKROOT/usr/lib/pkgconfig

cmake -S src/nv-attestation-cli -B build --compile-no-warning-as-error \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF \
  -DCMAKE_OSX_DEPLOYMENT_TARGET=$MACOSX_DEPLOYMENT_TARGET "${FC[@]}"
cmake --build build -j8
cp build/nvattest "$WORK/nvattest" && strip "$WORK/nvattest"
otool -L "$WORK/nvattest"
"$WORK/nvattest" version
