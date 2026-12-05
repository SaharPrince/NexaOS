#!/usr/bin/env bash
set -Eeuo pipefail

for command in wine wineboot timeout x86_64-w64-mingw32-gcc i686-w64-mingw32-gcc; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Missing Wine compatibility test dependency: %s\n' "$command" >&2
        exit 2
    fi
done

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
HELLO_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/hello.c"
API_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/win32_api_smoke.c"
for source in "$HELLO_SOURCE" "$API_SOURCE"; do
    if [[ ! -s "$source" ]]; then
        printf 'Wine smoke fixture is missing: %s\n' "$source" >&2
        exit 2
    fi
done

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

x86_64-w64-mingw32-gcc -static -O2 "$HELLO_SOURCE" -o "$TEMP_DIR/hello-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$HELLO_SOURCE" -o "$TEMP_DIR/hello-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$API_SOURCE" -ladvapi32 -o "$TEMP_DIR/win32-api-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$API_SOURCE" -ladvapi32 -o "$TEMP_DIR/win32-api-x86.exe"

for executable in \
    "$TEMP_DIR/hello-x64.exe" "$TEMP_DIR/hello-x86.exe" \
    "$TEMP_DIR/win32-api-x64.exe" "$TEMP_DIR/win32-api-x86.exe"; do
    test -s "$executable"
done

run_program() {
    local label="$1"
    local executable="$2"
    local marker="$3"
    local prefix="$4"
    local output

    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$5" WINEDEBUG=-all timeout 45s wine "$executable" 2>&1)"; then
        printf '%s failed:\n%s\n' "$label" "$output" >&2
        return 1
    fi
    if [[ "$output" != *"$marker"* ]]; then
        printf '%s did not emit the expected success marker:\n%s\n' "$label" "$output" >&2
        return 1
    fi
    printf '%s passed.\n' "$label"
}

run_architecture() {
    local label="$1"
    local architecture="$2"
    local prefix="$3"
    local hello="$4"
    local api="$5"
    local output

    mkdir -p "$prefix"
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all timeout 60s wineboot --init 2>&1)"; then
        printf '%s Wine prefix initialization failed:\n%s\n' "$label" "$output" >&2
        return 1
    fi
    run_program "$label basic process startup" "$hello" "NEXAOS_WINE_COMPAT_OK" "$prefix" "$architecture"
    run_program "$label Win32 API suite" "$api" "NEXAOS_WIN32_API_OK" "$prefix" "$architecture"
}

run_architecture "64-bit" "win64" "$TEMP_DIR/prefix-win64" \
    "$TEMP_DIR/hello-x64.exe" "$TEMP_DIR/win32-api-x64.exe"
run_architecture "32-bit" "win32" "$TEMP_DIR/prefix-win32" \
    "$TEMP_DIR/hello-x86.exe" "$TEMP_DIR/win32-api-x86.exe"
