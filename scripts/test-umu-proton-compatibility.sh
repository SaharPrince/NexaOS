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
SOURCE_FILE="$ROOT_DIR/engine/windows-compat/tests/fixtures/hello.c"
EXPECTED_MARKER="NEXAOS_WINE_COMPAT_OK"
UMU_VERSION="1.4.4-1"
PROTON_BUILD="UMU-Proton-11.0-2e"
STEAMRT_BUILD_ID="4.0.20261110.268882"
PROTONPATH="$XDG_DATA_HOME/Steam/compatibilitytools.d/${PROTON_BUILD}-x86_64"
STEAMRT_PATH="$XDG_DATA_HOME/umu/steamrt4"
UMU_EXECUTABLE="/usr/bin/umu-run"

for command in dpkg-query timeout mktemp rm readlink x86_64-w64-mingw32-gcc grep mkdir chmod find tail; do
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
LAUNCH_LOG="$TEMP_DIR/umu-proton-launch.log"
PROTON_LOG_DIR="$TEMP_DIR/proton-logs"
WINEPREFIX="$TEMP_DIR/prefix"

x86_64-w64-mingw32-gcc -static -O2 "$SOURCE_FILE" -o "$FIXTURE_EXE"
[[ -s "$FIXTURE_EXE" ]] || {
    printf 'The x64 Windows smoke fixture was not built.\n' >&2
    exit 1
}

# Use the exact locally installed Proton build and do not allow UMU to update
# the pinned Steam Linux Runtime during this reproducible test.
export WINEPREFIX PROTONPATH
export PROTON_VERB=waitforexitandrun
export UMU_LOG=1
export UMU_RUNTIME_UPDATE=0
# Proton redirects the Windows process stdout/stderr to its own log when enabled.
# Keep Wine diagnostics quiet while retaining the app output and Proton command header.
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
printf 'Launching the fixed NexaOS-owned x64 PE fixture as the first Proton operation...\n'
printf 'This first launch must create the private prefix and execute the Windows fixture.\n'

# UMU's documented empty-executable prefix-init invocation returns a
# ShellExecuteEx error with this Proton build even after doing prefix work.
# Launch the real fixture first so prefix creation and Windows execution are
# verified by the same Proton process rather than treating that error as pass.
if timeout --signal=TERM --kill-after=30s 240s \
    "$UMU_EXECUTABLE" "$FIXTURE_EXE" >"$LAUNCH_LOG" 2>&1; then
    printf 'PASS: UMU-managed Proton returned success for the x64 PE fixture.\n'
else
    status=$?
    printf 'FAIL: UMU-managed Proton launch exited with status %s.\n' "$status" >&2
    tail -n 240 "$LAUNCH_LOG" >&2 || true
    if [[ -d "$PROTON_LOG_DIR" ]]; then
        printf '%s\n' '--- Proton process logs ---' >&2
        find "$PROTON_LOG_DIR" -maxdepth 1 -type f -name 'steam-*.log' -print -exec tail -n 200 {} \; >&2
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

if ! grep -Fq -- "$EXPECTED_MARKER" "$LAUNCH_LOG" &&
   ! grep -R -Fq -- "$EXPECTED_MARKER" "$PROTON_LOG_DIR"; then
    printf 'FAIL: the Windows process did not emit its expected success marker.\n' >&2
    tail -n 240 "$LAUNCH_LOG" >&2 || true
    if [[ -d "$PROTON_LOG_DIR" ]]; then
        find "$PROTON_LOG_DIR" -maxdepth 1 -type f -name 'steam-*.log' -print -exec tail -n 200 {} \; >&2
    fi
    exit 1
fi

printf 'PASS: pinned UMU-managed Proton executed the x64 Windows process and returned its success marker.\n'
printf 'RESULT: UMU-managed prefix creation and x64 PE execution passed.\n'
