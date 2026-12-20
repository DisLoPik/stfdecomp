#!/usr/bin/env bash
# Builds GNU binutils 2.30 (the last release with Intel i960 support) into
# tools/i960-elf. Run it with an MSYS2 bash; the host compiler is w64devkit, so
# the resulting .exe files are plain Windows programs with no MSYS dependency.
#
#   C:/devkitPro/msys2/usr/bin/bash.exe scripts/build_binutils.sh
set -euo pipefail
export PATH=/usr/bin:/bin

root=$(cd "$(dirname "$0")/.." && pwd)
tools=$root/tools
ver=binutils-2.30
sha=6e46b8aeae2f727a36f0bd9505e405768a72218f1796f0d09757d45209871ae6

mkdir -p "$tools/dl" "$tools/src"
if [ ! -f "$tools/dl/$ver.tar.xz" ]; then
    curl -fsSL -o "$tools/dl/$ver.tar.xz" "https://ftp.gnu.org/gnu/binutils/$ver.tar.xz"
fi
echo "$sha  $tools/dl/$ver.tar.xz" | sha256sum -c -
[ -d "$tools/src/$ver" ] || tar -C "$tools/src" -xf "$tools/dl/$ver.tar.xz"

# Only the compiler comes from w64devkit. Its busybox sh/sed/grep must not
# shadow the MSYS2 ones, so call the tools by absolute path instead of PATH.
w=$(cygpath -m "$tools/w64devkit/bin")
build=$tools/src/build-binutils
rm -rf "$build"; mkdir -p "$build/tmp"; cd "$build"
# gcc falls back to C:\\WINDOWS for temporary files when these are unset.
export TMP=$(cygpath -m "$build/tmp") TEMP=$(cygpath -m "$build/tmp")

host=x86_64-w64-mingw32
../$ver/configure --build=$host --host=$host --target=i960-elf \
    --prefix="$(cygpath -m "$tools/i960-elf")" \
    --enable-obsolete --disable-nls --disable-werror --disable-gdb --disable-shared --disable-plugins \
    CC="$w/gcc.exe" AR="$w/ar.exe" RANLIB="$w/ranlib.exe" STRIP="$w/strip.exe" \
    WINDRES="$w/windres.exe" LD="$w/ld.exe" AS="$w/as.exe" NM="$w/nm.exe" \
    CC_FOR_BUILD="$w/gcc.exe" CFLAGS_FOR_BUILD="-O1 -w -std=gnu11" \
    CFLAGS="-O2 -w -std=gnu11 -fcommon" MAKEINFO=true > configure.log 2>&1

make -j"$(nproc)" MAKEINFO=true all-gas all-ld all-binutils > make.log 2>&1 ||
    { grep -nE 'error:|Error [0-9]' make.log | cut -c1-300 | head -20; exit 1; }
make MAKEINFO=true install-gas install-ld install-binutils > install.log 2>&1
"$tools/i960-elf/bin/i960-elf-as.exe" --version | head -1
