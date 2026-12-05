#!/usr/bin/env bash
set -Eeuo pipefail

for command in wine wineboot timeout x86_64-w64-mingw32-gcc i686-w64-mingw32-gcc; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Missing Wine compatibility test dependency: %s\n' "$command" >&2
        exit 2
    fi
done

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/hello.c"
if [[ ! -s "$SOURCE" ]]; then
    printf 'Wine smoke fixture is missing: %s\n' "$SOURCE" >&2
    exit 2
fi

TEMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nexaos-wine-smoke.XXXXXX")"
cleanup() {
    for prefix in "$TEMP_DIR/prefix-win64" "$TEMP_DIR/prefix-win32"; do
        if command -v wineserver >/dev/null 2>&1; then
            WINEPREFIX="$prefix" wineserver -k >/dev/null 2>&1 || true
        fi
    done
    rm -rf -- "$TEMP_DIR"
}
trap cleanup EXIT

x86_64-w64-mingw32-gcc -static -O2 "$SOURCE" -o "$TEMP_DIR/hello-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$SOURCE" -o "$TEMP_DIR/hello-x86.exe"
test -s "$TEMP_DIR/hello-x64.exe"
test -s "$TEMP_DIR/hello-x86.exe"

run_probe() {
    local label="$1"
    local architecture="$2"
    local executable="$3"
    local prefix="$4"
    local output

    mkdir -p "$prefix"
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all timeout 60s wineboot --init 2>&1)"; then
        printf '%s Wine prefix initialization failed:\n%s\n' "$label" "$output" >&2
        return 1
    fi
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all timeout 45s wine "$executable" 2>&1)"; then
        printf '%s Windows test program failed:\n%s\n' "$label" "$output" >&2
        return 1
    fi
    if [[ "$output" != *"NEXAOS_WINE_COMPAT_OK"* ]]; then
        printf '%s Windows test program did not emit the success marker:\n%s\n' "$label" "$output" >&2
        return 1
    fi
    printf '%s Wine execution passed.\n' "$label"
}

run_probe "64-bit" "win64" "$TEMP_DIR/hello-x64.exe" "$TEMP_DIR/prefix-win64"
run_probe "32-bit" "win32" "$TEMP_DIR/hello-x86.exe" "$TEMP_DIR/prefix-win32"
