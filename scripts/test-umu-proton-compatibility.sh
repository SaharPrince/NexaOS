#!/usr/bin/env bash
set -Eeuo pipefail
export PATH="/usr/bin:/usr/sbin:/bin:/sbin"
export LANG=C.UTF-8
export LC_ALL=C.UTF-8

: "${HOME:?HOME must be set for the unprivileged UMU test user}"
XDG_DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}"
XDG_CACHE_HOME="${XDG_CACHE_HOME:-${HOME}/.cache}"
export XDG_DATA_HOME XDG_CACHE_HOME

ROOT_DIR="$(cd -- "$(dirname -- "$BASH_SOURCE")/.." && pwd)"
SOURCE_FILE="$ROOT_DIR/engine/windows-compat/tests/fixtures/umu_gui_smoke.c"
EXPECTED_MARKER="NEXAOS_WINE_COMPAT_OK"
UMU_VERSION="1.4.4-1"
PROTON_BUILD="UMU-Proton-11.0-2e"
STEAMRT_BUILD_ID="4.0.20261110.268882"
PROTONPATH="$XDG_DATA_HOME/Steam/compatibilitytools.d/${PROTON_BUILD}-x86_64"
STEAMRT_PATH="$XDG_DATA_HOME/umu/steamrt4"
UMU_EXECUTABLE="/usr/bin/umu-run"

for command in dpkg-query timeout mktemp rm readlink x86_64-w64-mingw32-gcc grep mkdir chmod find tail ps lslocks kill head; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Missing UMU smoke-test dependency: %s\n' "$command" >&2
        exit 2
    fi
done

if [[ ! -x "$UMU_EXECUTABLE" || "$(readlink -f -- "$UMU_EXECUTABLE")" != "$UMU_EXECUTABLE" ]]; then
    printf 'UMU executable is missing, non-executable, or not the expected fixed path.\n' >&2
    exit 2
fi

INSTALLED_VERSION="$(dpkg-query -W -f='${Version}' python3-umu-launcher 2>/dev/null || true)"
if [[ "$INSTALLED_VERSION" != "$UMU_VERSION" ]]; then
    printf 'Unexpected UMU launcher version: expected %s, found %s.\n' "$UMU_VERSION" "$INSTALLED_VERSION" >&2
    exit 2
fi

if [[ ! -x "$PROTONPATH/proton" || ! -s "$PROTONPATH/toolmanifest.vdf" ]]; then
    printf 'The checksum-pinned %s runtime is missing or incomplete: %s\n' "$PROTON_BUILD" "$PROTONPATH" >&2
    exit 2
fi

if [[ ! -x "$STEAMRT_PATH/pressure-vessel/bin/pv-verify" ||
      ! -d "$STEAMRT_PATH/steamrt4_platform_${STEAMRT_BUILD_ID}" ]]; then
    printf 'The checksum-pinned Steam Linux Runtime 4 build is missing or incomplete: %s\n' "$STEAMRT_PATH" >&2
    exit 2
fi

if [[ ! -s "$SOURCE_FILE" || -L "$SOURCE_FILE" ]]; then
    printf 'The fixed NexaOS-owned PE fixture source is missing or invalid.\n' >&2
    exit 2
fi

TEMP_DIR="$(mktemp -d /tmp/nexaos-umu-proton-smoke.XXXXXX)"
chmod 0700 "$TEMP_DIR"
cleanup() {
    rm -rf -- "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

FIXTURE_EXE="$TEMP_DIR/nexaos-umu-smoke-x64.exe"
FIXTURE_EXE_WINDOWS="Z:${FIXTURE_EXE//\//\\}"
RESULT_FILE="$TEMP_DIR/nexaos-umu-smoke.result"
RESULT_FILE_WINDOWS="Z:${RESULT_FILE//\//\\}"
LAUNCH_LOG="$TEMP_DIR/umu-proton-launch.log"
PROTON_LOG_DIR="$TEMP_DIR/proton-logs"
WINEPREFIX="$TEMP_DIR/prefix"

x86_64-w64-mingw32-gcc -static -O2 -mwindows "$SOURCE_FILE" -o "$FIXTURE_EXE"
[[ -s "$FIXTURE_EXE" ]] || {
    printf 'The x64 Windows GUI smoke fixture was not built.\n' >&2
    exit 1
}

# Use the exact locally installed Proton build and do not allow UMU to update
# the pinned Steam Linux Runtime during this reproducible test.
export WINEPREFIX PROTONPATH
export STEAM_COMPAT_INSTALL_PATH="$TEMP_DIR"
export NEXAOS_RESULT_FILE="$RESULT_FILE_WINDOWS"
export PROTON_VERB=run
export UMU_LOG=1
export UMU_RUNTIME_UPDATE=0
# Completion is reported through Win32 file I/O, not console/stdout capture.
# Keep Proton launch diagnostics enabled for actionable failure logs.
export PROTON_LOG=1
export PROTON_LOG_DIR
export WINEDEBUG=-all
# Deliberately leave GAMEID unset: UMU's documented generic default is
# "umu-default", which does not apply title-specific ProtonFixes automatically.
unset GAMEID || true
unset UMU_NO_PROTON || true
mkdir -p -- "$XDG_CACHE_HOME"

printf 'UMU launcher version: %s\n' "$INSTALLED_VERSION"
printf 'Pinned Proton build: %s\n' "$PROTON_BUILD"
printf 'Pinned Steam Linux Runtime 4 build: %s\n' "$STEAMRT_BUILD_ID"
printf 'UMU game ID: umu-default (GAMEID intentionally unset)\n'
printf 'Proton verb: run (fresh private prefix; no prior session to wait for)\n'
printf 'Fixture: x64 Windows GUI subsystem; completion marker uses Win32 file I/O.\n'
printf 'Executable path: %s (Wine Z: mapping; bypasses Proton umu.exe shim).\n' "$FIXTURE_EXE_WINDOWS"
printf 'Launching through Proton direct Windows-path execution...\n'
printf 'This first launch must create the private prefix, write its marker, and exit.\n'

# UMU defaults to waitforexitandrun, which runs wineserver -w before starting
# the executable. That is intended for handoffs with an existing prefix
# session. This smoke creates a fresh private prefix and has no prior app to
# wait for, so use Proton's documented direct "run" verb.
DIAGNOSTIC_LOG="$TEMP_DIR/umu-process-diagnostics.log"
(
    sleep 30
    {
        printf '%s\n' '--- Process tree after 30 seconds ---'
        ps -eo pid,ppid,stat,wchan:32,etime,args --forest
        printf '%s\n' '--- File locks ---'
        lslocks -o PID,COMMAND,TYPE,MODE,PATH || true
        printf '%s\n' '--- Proton prefix files ---'
        find "$WINEPREFIX" -maxdepth 3 -printf '%y %p\n' 2>/dev/null | head -n 160
        printf '%s\n' '--- Proton default prefix files ---'
        find "$PROTONPATH/files/share/default_pfx" -maxdepth 2 -printf '%y %p\n' 2>/dev/null | head -n 100
        printf '%s\n' '--- Fixture result marker ---'
        if [[ -e "$RESULT_FILE" ]]; then ls -l -- "$RESULT_FILE"; cat -- "$RESULT_FILE"; else printf '%s\n' 'Result marker has not been created.'; fi
    } >"$DIAGNOSTIC_LOG" 2>&1
) &
MONITOR_PID=$!

if timeout --signal=TERM --kill-after=30s 240s \
    "$UMU_EXECUTABLE" "$FIXTURE_EXE_WINDOWS" >"$LAUNCH_LOG" 2>&1; then
    kill "$MONITOR_PID" 2>/dev/null || true
    wait "$MONITOR_PID" 2>/dev/null || true
    printf 'PASS: UMU-managed Proton returned success for the x64 PE fixture.\n'
else
    status=$?
    kill "$MONITOR_PID" 2>/dev/null || true
    wait "$MONITOR_PID" 2>/dev/null || true
    printf 'FAIL: UMU-managed Proton launch exited with status %s.\n' "$status" >&2
    tail -n 240 "$LAUNCH_LOG" >&2 || true
    if [[ -d "$PROTON_LOG_DIR" ]]; then
        printf '%s\n' '--- Proton process logs ---' >&2
        find "$PROTON_LOG_DIR" -maxdepth 1 -type f -name 'steam-*.log' -print -exec tail -n 200 {} \; >&2
    fi
    if [[ -s "$DIAGNOSTIC_LOG" ]]; then
        printf '%s\n' '--- Runtime process diagnostics ---' >&2
        tail -n 320 "$DIAGNOSTIC_LOG" >&2
    fi
    exit 1
fi

if ! grep -Fq -- "PROTONPATH=$PROTONPATH" "$LAUNCH_LOG"; then
    printf 'FAIL: UMU did not report the explicitly pinned Proton path.\n' >&2
    tail -n 200 "$LAUNCH_LOG" >&2 || true
    exit 1
fi

if ! grep -Fq -- "GAMEID=umu-default" "$LAUNCH_LOG"; then
    printf 'FAIL: UMU did not apply its documented generic default game ID.\n' >&2
    tail -n 200 "$LAUNCH_LOG" >&2 || true
    exit 1
fi

if ! grep -Fq -- "steamrt4_platform_${STEAMRT_BUILD_ID}: mtree is OK" "$LAUNCH_LOG"; then
    printf 'FAIL: UMU did not validate the pinned Steam Linux Runtime platform.\n' >&2
    tail -n 200 "$LAUNCH_LOG" >&2 || true
    exit 1
fi

if [[ ! -d "$WINEPREFIX/pfx/drive_c/windows" ]]; then
    printf 'FAIL: Proton did not create the expected WINEPREFIX/pfx Windows directory.\n' >&2
    tail -n 200 "$LAUNCH_LOG" >&2 || true
    exit 1
fi
printf 'PASS: private Proton prefix created at WINEPREFIX/pfx and Steam Runtime integrity verified.\n'

if ! grep -Fq -- "Proton: Executable is inside wine prefix, launching normally." "$LAUNCH_LOG"; then
    printf 'FAIL: Proton did not select its direct Windows-path execution branch.\n' >&2
    tail -n 240 "$LAUNCH_LOG" >&2 || true
    exit 1
fi
if grep -Fq -- "Proton: Executable a unix path, launching with /unix option." "$LAUNCH_LOG"; then
    printf 'FAIL: Proton unexpectedly routed the Windows executable through its umu.exe Unix-path shim.\n' >&2
    tail -n 240 "$LAUNCH_LOG" >&2 || true
    exit 1
fi
printf 'PASS: Proton selected direct Windows-path execution without the umu.exe shim.\n'

if [[ ! -s "$RESULT_FILE" ]] || ! grep -Fq -- "$EXPECTED_MARKER" "$RESULT_FILE"; then
    printf 'FAIL: the Windows process did not create its expected Win32 file-I/O success marker.\n' >&2
    tail -n 240 "$LAUNCH_LOG" >&2 || true
    if [[ -d "$PROTON_LOG_DIR" ]]; then
        find "$PROTON_LOG_DIR" -maxdepth 1 -type f -name 'steam-*.log' -print -exec tail -n 200 {} \; >&2
    fi
    exit 1
fi

printf 'PASS: pinned UMU-managed Proton executed the x64 Windows GUI process and returned its success marker.\n'
printf 'RESULT: UMU-managed prefix creation and x64 PE execution passed.\n'
