#!/bin/bash
# build.sh re-points a cached CMAKE_MAKE_PROGRAM that no longer exists, and
# leaves a live one alone. A stub cmake records its calls; nothing compiles.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "${T:?}"' EXIT
mkdir -p "$T/engine/scripts" "$T/engine/build" "$T/bin"
cp "$HERE/build.sh" "$T/engine/scripts/"
printf '#!/bin/sh\necho "$*" >> "%s/calls"\n' "$T" > "$T/bin/cmake"
chmod +x "$T/bin/cmake"
MAKE_FOUND="$(command -v make)"

run() {  # $1: the cached make program
    : > "$T/calls"
    printf 'CMAKE_MAKE_PROGRAM:FILEPATH=%s\n' "$1" > "$T/engine/build/CMakeCache.txt"
    PATH="$T/bin:$PATH" bash "$T/engine/scripts/build.sh" > /dev/null
}

run "$T/gone/gmake"
grep -qx -- "-DCMAKE_MAKE_PROGRAM=$MAKE_FOUND $T/engine/build" "$T/calls" \
    || { echo "FAIL: a missing make program was not re-pointed"; cat "$T/calls"; exit 1; }
grep -q -- '--build' "$T/calls" || { echo "FAIL: no build after re-pointing"; exit 1; }

run "$MAKE_FOUND"
if grep -q -- '-DCMAKE_MAKE_PROGRAM' "$T/calls"; then
    echo "FAIL: a live make program was reconfigured"; cat "$T/calls"; exit 1
fi
echo "ok: build.sh re-points a vanished make program and keeps a live one"
