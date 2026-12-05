#!/usr/bin/env bash
set -Eeuo pipefail
export PATH="/usr/bin:/usr/sbin:/bin:/sbin"

UNDER_XVFB=0
if [[ "$#" -gt 0 && "$1" == "--xvfb-child" ]]; then
    UNDER_XVFB=1
    shift
fi
if [[ "$#" -ne 0 ]]; then
    printf 'This runner accepts no user-selected executable or fixture path.\n' >&2
    exit 2
fi
FIXTURE_DIR="/usr/share/nexaos/compat-tests"

# A private virtual display prevents test windows from appearing on or
# interacting with the user's desktop.
if [[ "$UNDER_XVFB" -eq 0 ]]; then
    if ! command -v xvfb-run >/dev/null 2>&1; then
        printf 'The Compatibility Test Lab requires the xvfb and xauth packages.\n' >&2
        exit 2
    fi
    exec xvfb-run -a -s "-screen 0 1024x768x24 -nolisten tcp" "$0" --xvfb-child
fi

for command in wine wineboot wineserver timeout; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Missing Wine compatibility test dependency: %s\n' "$command" >&2
        exit 2
    fi
done

if [[ ! -d "$FIXTURE_DIR" || -L "$FIXTURE_DIR" ]]; then
    printf 'NexaOS-owned compatibility fixtures are not installed at: %s\n' "$FIXTURE_DIR" >&2
    exit 2
fi

for fixture in \
    hello-x64.exe hello-x86.exe \
    win32-api-x64.exe win32-api-x86.exe \
    win32-gui-x64.exe win32-gui-x86.exe \
    win32-gdi-x64.exe win32-gdi-x86.exe \
    win32-shell-x64.exe win32-shell-x86.exe; do
    path="$FIXTURE_DIR/$fixture"
    if [[ ! -f "$path" || -L "$path" || ! -s "$path" ]]; then
        printf 'A required NexaOS-owned test fixture is missing or invalid: %s\n' "$fixture" >&2
        exit 2
    fi
done

CACHE_ROOT="$HOME/.cache"
XDG_CACHE_VALUE="$(printenv XDG_CACHE_HOME || true)"
if [[ -n "$XDG_CACHE_VALUE" ]]; then
    CACHE_ROOT="$XDG_CACHE_VALUE"
fi
mkdir -p -- "$CACHE_ROOT"
if [[ -L "$CACHE_ROOT" || ! -d "$CACHE_ROOT" ]]; then
    printf 'The compatibility test cache path is not a normal directory.\n' >&2
    exit 2
fi

TEMP_DIR="$(mktemp -d "$CACHE_ROOT/nexaos-compat-lab.XXXXXX")"
chmod 0700 "$TEMP_DIR"
PREFIX64="$TEMP_DIR/prefix-win64"
PREFIX32="$TEMP_DIR/prefix-win32"
TOTAL=0
PASSED=0
FAILED=0

cleanup() {
    for prefix in "$PREFIX64" "$PREFIX32"; do
        if command -v wineserver >/dev/null 2>&1; then
            WINEPREFIX="$prefix" wineserver -k >/dev/null 2>&1 || true
        fi
    done
    rm -rf -- "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

run_program() {
    local label="$1"
    local executable="$2"
    local marker="$3"
    local prefix="$4"
    local architecture="$5"
    local output
    TOTAL=$((TOTAL + 1))

    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all timeout 45s wine "$executable" 2>&1)"; then
        printf 'FAIL: %s\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    if [[ "$output" != *"$marker"* ]]; then
        printf 'FAIL: %s did not emit its success marker\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    PASSED=$((PASSED + 1))
    printf 'PASS: %s\n' "$label"
    return 0
}

run_architecture() {
    local label="$1"
    local architecture="$2"
    local suffix="$3"
    local prefix="$4"
    local output

    mkdir -p -- "$prefix"
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all timeout 60s wineboot --init 2>&1)"; then
        printf 'FAIL: %s Wine prefix initialization\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 5))
        TOTAL=$((TOTAL + 5))
        return 0
    fi

    run_program "$label basic process startup" "$FIXTURE_DIR/hello-$suffix.exe" \
        "NEXAOS_WINE_COMPAT_OK" "$prefix" "$architecture" || true
    run_program "$label Win32 API suite" "$FIXTURE_DIR/win32-api-$suffix.exe" \
        "NEXAOS_WIN32_API_OK" "$prefix" "$architecture" || true
    run_program "$label Win32 GUI controls/events/list-view" "$FIXTURE_DIR/win32-gui-$suffix.exe" \
        "NEXAOS_WIN32_GUI_CONTROLS_OK" "$prefix" "$architecture" || true
    run_program "$label GDI drawing/fonts/text/pixels" "$FIXTURE_DIR/win32-gdi-$suffix.exe" \
        "NEXAOS_WIN32_GDI_OK" "$prefix" "$architecture" || true
    run_program "$label Shell known folders/COM shortcut round-trip" "$FIXTURE_DIR/win32-shell-$suffix.exe" \
        "NEXAOS_WIN32_SHELL_COM_OK" "$prefix" "$architecture" || true
}

export WINEDEBUG=-all
export TMPDIR="$TEMP_DIR"

printf 'NexaOS Compatibility Test Lab\n'
printf 'Scope: 10 project-owned fixtures; no user-selected EXE files\n'
printf 'Environment: temporary Wine prefixes and private virtual X display\n'
run_architecture "64-bit" "win64" "x64" "$PREFIX64"
run_architecture "32-bit" "win32" "x86" "$PREFIX32"

printf 'RESULT: %d/%d passed; %d failed\n' "$PASSED" "$TOTAL" "$FAILED"
if [[ "$FAILED" -ne 0 || "$PASSED" -ne 10 ]]; then
    exit 1
fi
