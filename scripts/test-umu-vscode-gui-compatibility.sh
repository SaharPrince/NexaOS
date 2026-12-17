#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export PATH="/usr/bin:/usr/sbin:/bin:/sbin"
export LANG=C.UTF-8
export LC_ALL=C.UTF-8

: "${HOME:?HOME must be set for the isolated UMU test user}"
: "${DISPLAY:?A private X display is required for the visible-window test}"

ROOT_DIR="$(cd -- "$(dirname -- "$BASH_SOURCE")/.." && pwd)"
SOURCE_FILE="$ROOT_DIR/engine/windows-compat/tests/fixtures/real_app_window_smoke.c"
OUTPUT_DIR="${NEXAOS_UMU_VSCODE_OUTPUT:-$HOME/nexaos-umu-vscode-gui-results}"
XDG_DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
XDG_CACHE_HOME="${XDG_CACHE_HOME:-$HOME/.cache}"
UMU_EXECUTABLE="/usr/bin/umu-run"
UMU_VERSION="1.4.4-1"
PROTON_BUILD="UMU-Proton-11.0-2e"
STEAMRT_BUILD_ID="4.0.20261110.268882"
PROTONPATH="$XDG_DATA_HOME/Steam/compatibilitytools.d/${PROTON_BUILD}-x86_64"
STEAMRT_PATH="$XDG_DATA_HOME/umu/steamrt4"
VS_CODE_VERSION="1.150.0"
VS_CODE_ARCHIVE_SHA256="8c9d11299e55e46248c344542a9aa0b4943297ff06665fed4c3033b1c6e30f01"
VS_CODE_EXE_SHA256="5e7b5ef5514e5cbfe6011e374bc897f5f9afa7a6f4f05fadad9fc74036fc07f1"
VS_CODE_URL="https://update.code.visualstudio.com/${VS_CODE_VERSION}/win32-x64-archive/stable"

mkdir -p -- "$OUTPUT_DIR" "$XDG_CACHE_HOME"
chmod 0700 "$OUTPUT_DIR" "$XDG_CACHE_HOME"

# UMU 1.4.4 resolves a Z:-drive executable through pathlib.Path.resolve().
# This job is started by sudo from the runner's private workspace, which the
# unprivileged test user cannot traverse. Use an owned, accessible cwd before
# passing the helper to UMU; otherwise path resolution fails before Proton runs.
cd -- "$HOME"

for command in curl sha256sum unzip python3 x86_64-w64-mingw32-gcc timeout ps xwininfo dpkg-query; do
    command -v "$command" >/dev/null 2>&1 || {
        printf 'Missing required GUI compatibility test dependency: %s\n' "$command" >&2
        exit 2
    }
done

[[ -x "$UMU_EXECUTABLE" && "$(readlink -f -- "$UMU_EXECUTABLE")" == "$UMU_EXECUTABLE" ]] || {
    echo "The fixed /usr/bin/umu-run executable is unavailable." >&2
    exit 2
}
[[ "$(dpkg-query -W -f='${Version}' python3-umu-launcher 2>/dev/null)" == "$UMU_VERSION" ]] || {
    echo "Unexpected UMU launcher package version." >&2
    exit 2
}
[[ -x "$PROTONPATH/proton" && -s "$PROTONPATH/toolmanifest.vdf" ]] || {
    echo "The pinned UMU Proton runtime is missing or incomplete." >&2
    exit 2
}
[[ -x "$STEAMRT_PATH/pressure-vessel/bin/pv-verify" &&
   -d "$STEAMRT_PATH/steamrt4_platform_${STEAMRT_BUILD_ID}" ]] || {
    echo "The pinned Steam Linux Runtime 4 platform is missing or incomplete." >&2
    exit 2
}
[[ -s "$SOURCE_FILE" && ! -L "$SOURCE_FILE" ]] || {
    echo "The existing NexaOS strict real-application window helper source is missing." >&2
    exit 2
}

TEMP_DIR="$(mktemp -d "$XDG_CACHE_HOME/nexaos-umu-vscode-gui.XXXXXX")"
PREFIX="$TEMP_DIR/prefix"
APP_SOURCE="$TEMP_DIR/vscode-source"
APP_ARCHIVE="$TEMP_DIR/vscode-win32-x64-stable.zip"
HELPER="$TEMP_DIR/real-app-window-smoke-x64.exe"
UMU_LOG_FILE="$OUTPUT_DIR/umu-launch.log"
ENV_LOG="$OUTPUT_DIR/environment.txt"
PROCESS_LOG="$OUTPUT_DIR/process-and-window-snapshot.txt"
PROTON_LOG_DIR="$OUTPUT_DIR/proton-logs"
mkdir -m 0700 "$APP_SOURCE" "$PROTON_LOG_DIR"

cleanup() {
    rm -rf -- "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

{
    printf 'UMU_VERSION=%s\n' "$UMU_VERSION"
    printf 'PROTON_BUILD=%s\n' "$PROTON_BUILD"
    printf 'STEAMRT_BUILD_ID=%s\n' "$STEAMRT_BUILD_ID"
    printf 'VS_CODE_VERSION=%s\n' "$VS_CODE_VERSION"
    printf 'VS_CODE_ARCHIVE_SHA256_EXPECTED=%s\n' "$VS_CODE_ARCHIVE_SHA256"
    printf 'VS_CODE_EXE_SHA256_EXPECTED=%s\n' "$VS_CODE_EXE_SHA256"
    printf 'DISPLAY=%s\n' "$DISPLAY"
    printf 'RUNTIME_PREFIX=%s\n' "$PREFIX"
} > "$ENV_LOG"

printf 'Downloading the checksum-pinned VS Code %s archive...\n' "$VS_CODE_VERSION"
curl --fail --location --retry 3 --retry-all-errors \
    --connect-timeout 20 --max-time 900 \
    "$VS_CODE_URL" --output "$APP_ARCHIVE"
printf '%s  %s\n' "$VS_CODE_ARCHIVE_SHA256" "$APP_ARCHIVE" | sha256sum --check -
unzip -tqq "$APP_ARCHIVE"
unzip -q "$APP_ARCHIVE" -d "$APP_SOURCE"

CODE_EXE="$(find "$APP_SOURCE" -maxdepth 6 -type f -iname Code.exe -print -quit)"
[[ -n "$CODE_EXE" && -s "$CODE_EXE" && ! -L "$CODE_EXE" ]] || {
    echo "The pinned VS Code archive did not contain Code.exe." >&2
    exit 1
}
ACTUAL_CODE_SHA="$(sha256sum "$CODE_EXE" | awk '{print $1}')"
[[ "$ACTUAL_CODE_SHA" == "$VS_CODE_EXE_SHA256" ]] || {
    printf 'Code.exe checksum mismatch: expected %s, got %s\n' "$VS_CODE_EXE_SHA256" "$ACTUAL_CODE_SHA" >&2
    exit 1
}
APP_ROOT="$(dirname "$CODE_EXE")"
APP_MANIFEST="$(find "$APP_SOURCE" -path '*/resources/app/package.json' -type f -print -quit)"
[[ -n "$APP_MANIFEST" && -s "$APP_MANIFEST" ]] || {
    echo "VS Code application manifest was not found." >&2
    exit 1
}
ACTUAL_VERSION="$(python3 - "$APP_MANIFEST" <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    print(json.load(stream).get("version", "unknown"))
PY
)"
[[ "$ACTUAL_VERSION" == "$VS_CODE_VERSION" ]] || {
    printf 'VS Code version mismatch: expected %s, got %s\n' "$VS_CODE_VERSION" "$ACTUAL_VERSION" >&2
    exit 1
}
printf 'Verified VS Code %s Code.exe SHA-256: %s\n' "$ACTUAL_VERSION" "$ACTUAL_CODE_SHA" | tee -a "$ENV_LOG"

printf 'Building the existing NexaOS strict visible-window helper...\n'
x86_64-w64-mingw32-gcc -static -O2 "$SOURCE_FILE" -o "$HELPER"
[[ -s "$HELPER" ]] || {
    echo "The strict GUI helper did not compile." >&2
    exit 1
}
printf 'GUI_HELPER_SHA256=%s\n' "$(sha256sum "$HELPER" | awk '{print $1}')" >> "$ENV_LOG"

# Experimental promotion gate: preserve this exact runtime/app identity in each run.
# Match NexaOS WindowsAppRunner._prepare_umu_prefix(): UMU initializes the
# selected WINEPREFIX with a real Windows command before the application runs.
export HOME XDG_DATA_HOME XDG_CACHE_HOME
export WINEPREFIX="$PREFIX"
export PROTONPATH
export GAMEID=0
export PROTON_VERB=run
export UMU_LOG=1
export UMU_RUNTIME_UPDATE=0
export PROTON_USE_XALIA=0
export PROTON_LOG=1
export PROTON_LOG_DIR
export WINEDEBUG=-all
export STEAM_COMPAT_INSTALL_PATH="$PREFIX/drive_c"

printf 'Initializing a fresh isolated prefix through the pinned UMU/Proton runtime...\n'
if ! timeout --signal=TERM --kill-after=20s 240s \
    "$UMU_EXECUTABLE" 'C:\windows\system32\cmd.exe' /c exit 0 \
    > "$OUTPUT_DIR/prefix-initialization.log" 2>&1; then
    tail -n 160 "$OUTPUT_DIR/prefix-initialization.log" >&2 || true
    exit 1
fi

# Proton may keep its actual Windows prefix in <WINEPREFIX>/pfx. Resolve the
# active C: root from the created system32/cmd.exe instead of assuming a layout.
if [[ -f "$PREFIX/pfx/drive_c/windows/system32/cmd.exe" ]]; then
    WINDOWS_C_ROOT="$PREFIX/pfx/drive_c"
    PREFIX_LAYOUT="umu_pfx_subdirectory"
elif [[ -f "$PREFIX/drive_c/windows/system32/cmd.exe" ]]; then
    WINDOWS_C_ROOT="$PREFIX/drive_c"
    PREFIX_LAYOUT="direct_wineprefix"
else
    echo "UMU initialized no recognized Windows C: prefix layout." >&2
    find "$PREFIX" -maxdepth 4 -printf '%y %p\n' > "$OUTPUT_DIR/prefix-layout-failure.txt" 2>&1 || true
    exit 1
fi
printf 'PREFIX_LAYOUT=%s\nWINDOWS_C_ROOT=%s\n' "$PREFIX_LAYOUT" "$WINDOWS_C_ROOT" | tee -a "$ENV_LOG"

APP_DEST="$WINDOWS_C_ROOT/NexaOSCompat/real-apps/vscode-stable-x64"
PROFILE_DIR="$WINDOWS_C_ROOT/NexaOSCompat/vscode-profile"
EXTENSIONS_DIR="$WINDOWS_C_ROOT/NexaOSCompat/vscode-extensions"
mkdir -p "$APP_DEST" "$PROFILE_DIR" "$EXTENSIONS_DIR"
cp -a "$APP_ROOT/." "$APP_DEST/"
DOC_HOST="$WINDOWS_C_ROOT/NexaOSCompat/vscode-smoke.txt"
printf 'NexaOS UMU/Proton real GUI compatibility test.\n' > "$DOC_HOST"

# Use the exact VS Code command-line profile already used by the Wine GUI test.
APP_ARGS='--disable-gpu --no-sandbox --disable-extensions --enable-logging=file --log-file=C:\NexaOSCompat\electron-debug.log --v=1 --user-data-dir=C:\NexaOSCompat\vscode-profile --extensions-dir=C:\NexaOSCompat\vscode-extensions --new-window'
HELPER_WIN="Z:${HELPER//\//\\}"
CODE_WIN='C:\NexaOSCompat\real-apps\vscode-stable-x64\Code.exe'
DOC_WIN='C:\NexaOSCompat\vscode-smoke.txt'

# UMU launches the helper from the host temp directory; the inner Code.exe is created by the helper.
export STEAM_COMPAT_INSTALL_PATH="$TEMP_DIR"
export NEXAOS_VSCODE_AB_DIAGNOSTICS=1
export NEXAOS_VSCODE_AB_SOAK_SECONDS=55
export NEXAOS_WINDOW_DIAGNOSTIC_HOLD_MS=1000

printf 'Launching VS Code through UMU/Proton and the existing strict GUI helper...\n'
set +e
timeout --signal=TERM --kill-after=30s 300s \
    "$UMU_EXECUTABLE" "$HELPER_WIN" "$CODE_WIN" "$DOC_WIN" "$APP_ARGS" \
    > "$UMU_LOG_FILE" 2>&1
RUN_STATUS=$?
set -e
printf 'UMU_GUI_RUN_EXIT=%s\n' "$RUN_STATUS" | tee -a "$ENV_LOG"

{
    printf '%s\n' '--- Host process snapshot ---'
    ps -u "$(id -un)" -o pid,ppid,stat,etime,args --forest
    printf '%s\n' '--- X11 window tree ---'
    xwininfo -root -tree 2>&1 || true
    printf '%s\n' '--- Prefix layout (bounded) ---'
    find "$PREFIX" -maxdepth 4 -printf '%y %p\n' 2>&1 | sed -n '1,220p'
} > "$PROCESS_LOG"

if [[ "$RUN_STATUS" -ne 0 ]]; then
    printf 'FAIL: UMU/Proton GUI helper exited with status %s.\n' "$RUN_STATUS" >&2
    tail -n 240 "$UMU_LOG_FILE" >&2 || true
    exit 1
fi

# The Windows helper runs as a Proton child, so its Win32 stdout/stderr
# is captured in Proton's per-process log, not UMU's launcher log.
PROTON_APP_LOG="$PROTON_LOG_DIR/steam-0.log"
if [[ ! -s "$PROTON_APP_LOG" ]]; then
    echo "FAIL: Proton did not produce the expected application log." >&2
    tail -n 240 "$UMU_LOG_FILE" >&2 || true
    exit 1
fi

for marker in \
    'NEXAOS_REAL_APP_WINDOW_OK: verified application window was detected and closed cleanly' \
    'VSCODE_AB_RESPONSIVENESS stage=before_soak result=responsive' \
    'VSCODE_AB_RESPONSIVENESS stage=after_soak result=responsive' \
    'VSCODE_AB_SHUTDOWN_OK: visible editor closed cleanly'; do
    if ! grep -Fq -- "$marker" "$PROTON_APP_LOG"; then
        printf 'FAIL: strict GUI evidence is missing: %s\n' "$marker" >&2
        tail -n 240 "$PROTON_APP_LOG" >&2 || true
        tail -n 120 "$UMU_LOG_FILE" >&2 || true
        exit 1
    fi
done

if ! grep -Fq -- "PROTONPATH=$PROTONPATH" "$UMU_LOG_FILE"; then
    echo "FAIL: UMU did not report the expected pinned Proton path." >&2
    tail -n 160 "$UMU_LOG_FILE" >&2 || true
    exit 1
fi

printf 'PASS: pinned UMU/Proton displayed VS Code, remained responsive, and closed cleanly.\n'
printf 'RESULT: strict real-application GUI test passed under the isolated UMU/Proton runtime.\n'
