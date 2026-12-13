#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENGINE_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$ENGINE_DIR/build"
CPU_COUNT="${CPU_COUNT:-$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 8)}"

if [ ! -f "$BUILD_DIR/CMakeCache.txt" ]; then
    echo "Error: CMake not configured. Run 'make engine/setup' first." >&2
    exit 1
fi

# Inside agent-safehouse, xcodebuild is sandboxed off, so clang can't shell
# out to it to locate the SDK. Pin the Command Line Tools toolchain when
# nothing else is set; falls through silently if CLT isn't installed.
if [ -z "${DEVELOPER_DIR:-}" ] && [ -d /Library/Developer/CommandLineTools ]; then
    export DEVELOPER_DIR=/Library/Developer/CommandLineTools
fi
if [ -z "${SDKROOT:-}" ] && [ -d /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk ]; then
    export SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk
fi

# A configured tree keeps the make program it found at configure time. When
# that binary goes away (Homebrew's `make` uninstalled, 2026-11-01), every
# build of the tree dies on "no such file or directory" until it is
# reconfigured: 27 of 36 trees on the founder's Mac, and the 15-minute INBOX
# sort failed 138 times in a row on it. Re-point the cache at a make that
# exists; the rest of the configuration is kept.
MAKE_PROGRAM="$(sed -n 's/^CMAKE_MAKE_PROGRAM:FILEPATH=//p' "$BUILD_DIR/CMakeCache.txt")"
if [ -n "$MAKE_PROGRAM" ] && [ ! -x "$MAKE_PROGRAM" ]; then
    FOUND="$(command -v make)" || { echo "Error: $MAKE_PROGRAM is gone and no make is on PATH." >&2; exit 1; }
    echo "[build] $MAKE_PROGRAM is gone, reconfiguring with $FOUND"
    cmake -DCMAKE_MAKE_PROGRAM="$FOUND" "$BUILD_DIR"
fi

echo "[build] Building..."
cmake --build "$BUILD_DIR" -j"$CPU_COUNT"

echo "[build] Done. Binary at: $BUILD_DIR/spam_classifier"
