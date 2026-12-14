#!/usr/bin/env bash
set -Eeuo pipefail
export LANG=C.UTF-8
export LC_ALL=C.UTF-8

UNDER_XVFB=0
if [[ "$#" -gt 0 && "$1" == "--xvfb-child" ]]; then
    UNDER_XVFB=1
    shift
fi
if [[ "$#" -ne 0 ]]; then
    printf 'This experiment accepts no user-selected executable, installer, or path.\n' >&2
    exit 2
fi
if [[ "$UNDER_XVFB" -eq 0 ]]; then
    if ! command -v xvfb-run >/dev/null 2>&1; then
        printf 'The VS Code A/B experiment requires xvfb-run.\n' >&2
        exit 2
    fi
    exec xvfb-run -a -s "-screen 0 1024x768x24 -nolisten tcp" bash "$0" --xvfb-child
fi

if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    printf 'Run the VS Code A/B experiment as the unprivileged compatibility-test user.\n' >&2
    exit 2
fi

for command in wine wineboot winecfg wineserver timeout unzip sha256sum realpath find python3; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Missing VS Code A/B dependency: %s\n' "$command" >&2
        exit 2
    fi
done

FIXTURE_DIR="/usr/share/nexaos/compat-tests"
REAL_APP_DIR="/usr/share/nexaos/real-apps"
ARCHIVE="$REAL_APP_DIR/vscode-win32-x64-stable.zip"
WINDOW_HELPER="$FIXTURE_DIR/real-app-window-smoke-x64.exe"
LOG_ROOT="$(printenv NEXAOS_COMPAT_LOG_DIR 2>/dev/null || true)"
if [[ -z "$LOG_ROOT" || "$LOG_ROOT" != /* ]]; then
    printf 'NEXAOS_COMPAT_LOG_DIR must be an absolute path for the VS Code A/B logs.\n' >&2
    exit 2
fi
if [[ -L "$LOG_ROOT" || ! -d "$LOG_ROOT" || ! -w "$LOG_ROOT" ]]; then
    printf 'NEXAOS_COMPAT_LOG_DIR must be a writable, non-symlink directory.\n' >&2
    exit 2
fi
LOG_DIR="$LOG_ROOT/vscode-directcomposition-ab"
mkdir -p -- "$LOG_DIR"
if [[ -L "$LOG_DIR" || ! -d "$LOG_DIR" || ! -w "$LOG_DIR" ]]; then
    printf 'The VS Code A/B log directory must be writable and must not be a symlink.\n' >&2
    exit 2
fi

if [[ ! -f "$ARCHIVE" || -L "$ARCHIVE" || ! -s "$ARCHIVE" ]]; then
    printf 'The previously verified Visual Studio Code archive is unavailable: %s\n' "$ARCHIVE" >&2
    exit 2
fi
if [[ ! -f "$WINDOW_HELPER" || -L "$WINDOW_HELPER" || ! -s "$WINDOW_HELPER" ]]; then
    printf 'The compiled, fixed-path VS Code window helper is unavailable: %s\n' "$WINDOW_HELPER" >&2
    exit 2
fi
if ! unzip -tqq "$ARCHIVE" >/dev/null 2>&1; then
    printf 'The Visual Studio Code archive failed its ZIP integrity check.\n' >&2
    exit 1
fi
if ! unzip -Z1 "$ARCHIVE" | awk '
    BEGIN { valid = 1 }
    /^\// || /^[A-Za-z]:/ { valid = 0 }
    {
        path = $0
        gsub(/\\/, "/", path)
        if (path ~ /(^|\/)\.\.(\/|$)/) valid = 0
    }
    END { if (!valid) exit 1 }
'; then
    printf 'The Visual Studio Code archive contains an unsafe path.\n' >&2
    exit 1
fi

TEMP_DIR="$(mktemp -d "/tmp/nexaos-vscode-ab.XXXXXX")"
chmod 0700 "$TEMP_DIR"
PREFIX_BASELINE="$TEMP_DIR/prefix-baseline"
PREFIX_DIRECT_COMPOSITION="$TEMP_DIR/prefix-disable-direct-composition"
SOURCE_DIR="$TEMP_DIR/vscode-source"
mkdir -p -- "$SOURCE_DIR"
cleanup() {
    for prefix in "$PREFIX_BASELINE" "$PREFIX_DIRECT_COMPOSITION"; do
        if [[ -d "$prefix" ]]; then
            WINEPREFIX="$prefix" wineserver -k >/dev/null 2>&1 || true
            WINEPREFIX="$prefix" wineserver -w >/dev/null 2>&1 || true
        fi
    done
    rm -rf -- "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf '%s\n' '=== VS Code DirectComposition A/B experiment ==='
printf 'Wine runtime: %s\n' "$(wine --version)"
printf 'Archive SHA-256: %s\n' "$(sha256sum "$ARCHIVE" | awk '{print $1}')"
unzip -q "$ARCHIVE" -d "$SOURCE_DIR"
APP_PATH="$(find "$SOURCE_DIR" -maxdepth 5 -type f -iname Code.exe -print -quit)"
APP_MANIFEST="$(find "$SOURCE_DIR" -path '*/resources/app/package.json' -type f -print -quit)"
if [[ -z "$APP_PATH" || -L "$APP_PATH" || ! -s "$APP_PATH" ||
      -z "$APP_MANIFEST" || -L "$APP_MANIFEST" || ! -s "$APP_MANIFEST" ]]; then
    printf 'The staged VS Code archive is missing Code.exe or its app manifest.\n' >&2
    exit 1
fi
APP_VERSION="$(python3 - "$APP_MANIFEST" <<'PY'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    package = json.load(stream)
version = package.get("version")
if not isinstance(version, str) or not version:
    raise SystemExit("VS Code application version is missing from package.json")
print(version)
PY
)"
APP_RELATIVE="$(realpath --relative-to="$SOURCE_DIR" "$APP_PATH")"
APP_RELATIVE_WIN="$(printf '%s' "$APP_RELATIVE" | tr '/' '\\')"
APP_WIN_PATH="C:\\NexaOSCompat\\real-apps\\vscode-stable-x64\\$APP_RELATIVE_WIN"
APP_SHA256="$(sha256sum "$APP_PATH" | awk '{print $1}')"
DOC_WIN_PATH='C:\NexaOSCompat\vscode-smoke.txt'
printf 'VS Code app version: %s\n' "$APP_VERSION"
printf 'Code.exe SHA-256: %s\n' "$APP_SHA256"
printf 'Code.exe relative path: %s\n' "$APP_RELATIVE"

BASELINE_ARGS='--disable-gpu --no-sandbox --disable-extensions --enable-logging=file --log-file=C:\NexaOSCompat\electron-debug.log --v=1 --user-data-dir=C:\NexaOSCompat\vscode-profile --extensions-dir=C:\NexaOSCompat\vscode-extensions --new-window'
DIRECT_COMPOSITION_ARGS='--disable-gpu --disable-direct-composition --no-sandbox --disable-extensions --enable-logging=file --log-file=C:\NexaOSCompat\electron-debug.log --v=1 --user-data-dir=C:\NexaOSCompat\vscode-profile --extensions-dir=C:\NexaOSCompat\vscode-extensions --new-window'

prepare_prefix() {
    local prefix="$1"
    local target_dir="$prefix/drive_c/NexaOSCompat/real-apps/vscode-stable-x64"
    local windows_log="$LOG_DIR/$(basename "$prefix")-windows-version.log"
    local registry_output=""

    mkdir -p -- "$prefix"
    WINEPREFIX="$prefix" WINEARCH=win64 WINEDEBUG=-all wineboot --init
    WINEPREFIX="$prefix" wineserver -w

    if ! WINEPREFIX="$prefix" WINEARCH=win64 WINEDEBUG=-all \
        timeout 30s winecfg -v win10 > "$windows_log" 2>&1; then
        printf 'Could not configure the A/B prefix as Windows 10: %s\\n' "$prefix" >&2
        cat "$windows_log" >&2
        return 1
    fi
    if ! registry_output="$(WINEPREFIX="$prefix" WINEARCH=win64 WINEDEBUG=-all \
        timeout 30s wine reg query 'HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion' 2>&1)"; then
        printf 'Could not verify the Windows identity of the A/B prefix: %s\\n' "$prefix" >&2
        printf '%s\\n' "$registry_output" >&2
        return 1
    fi
    printf '%s\\n' "$registry_output" >> "$windows_log"
    if ! grep -Eiq 'ProductName[[:space:]]+REG_SZ[[:space:]]+Microsoft Windows 10([[:space:]]|$)' <<< "$registry_output" \
        || ! grep -Eiq 'CurrentMajorVersionNumber[[:space:]]+REG_DWORD[[:space:]]+0x0*a([[:space:]]|$)' <<< "$registry_output" \
        || ! grep -Eiq 'CurrentMinorVersionNumber[[:space:]]+REG_DWORD[[:space:]]+0x0*0([[:space:]]|$)' <<< "$registry_output"; then
        printf 'A/B prefix did not report Windows 10 identity: %s\\n' "$prefix" >&2
        printf '%s\\n' "$registry_output" >&2
        return 1
    fi

    mkdir -p -- "$target_dir" "$prefix/drive_c/NexaOSCompat/vscode-profile" \
        "$prefix/drive_c/NexaOSCompat/vscode-extensions"
    cp -a -- "$SOURCE_DIR/." "$target_dir/"
    printf 'NexaCompat controlled DirectComposition A/B editor smoke.\n' \
        > "$prefix/drive_c/NexaOSCompat/vscode-smoke.txt"
    if [[ ! -f "$target_dir/$APP_RELATIVE" ||
          "$(sha256sum "$target_dir/$APP_RELATIVE" | awk '{print $1}')" != "$APP_SHA256" ]]; then
        printf 'The staged Code.exe copy does not match the shared A/B source archive.\n' >&2
        return 1
    fi
}

run_arm() {
    local arm="$1"
    local prefix="$2"
    local arguments="$3"
    local arm_log="$LOG_DIR/$arm.log"
    local electron_log="$prefix/drive_c/NexaOSCompat/electron-debug.log"
    local status=0

    printf '\n=== Arm: %s ===\n' "$arm"
    printf 'Prefix: %s\n' "$prefix"
    printf 'Only argument difference: %s\n' \
        "$([[ "$arm" == "baseline" ]] && printf 'none' || printf '--disable-direct-composition')"
    if env HOME="${HOME:?HOME must be set for Wine}" \
        WINEPREFIX="$prefix" WINEARCH=win64 WINEDEBUG=-all \
        NEXAOS_VSCODE_AB_DIAGNOSTICS=1 NEXAOS_VSCODE_AB_SOAK_SECONDS=55 \
        timeout 100s wine "$WINDOW_HELPER" "$APP_WIN_PATH" "$DOC_WIN_PATH" "$arguments" \
        > "$arm_log" 2>&1; then
        status=0
    else
        status=$?
    fi

    if [[ -s "$electron_log" && ! -L "$electron_log" ]]; then
        cp -- "$electron_log" "$LOG_DIR/$arm-electron-debug.log"
    fi
    if grep -Fq 'Terminating current process after 15 seconds with no connection' "$LOG_DIR/$arm-electron-debug.log" 2>/dev/null; then
        printf 'NETWORK_SERVICE_TIMEOUT_DIAGNOSTIC arm=%s observed=1 blocking=0\n' "$arm" | tee -a "$arm_log"
    else
        printf 'NETWORK_SERVICE_TIMEOUT_DIAGNOSTIC arm=%s observed=0 blocking=0\n' "$arm" | tee -a "$arm_log"
    fi

    if [[ "$status" -eq 0 ]] &&
       grep -Fq 'VSCODE_AB_PROFILE=' "$arm_log" &&
       grep -Fq 'VSCODE_AB_RESPONSIVENESS stage=before_soak result=responsive' "$arm_log" &&
       grep -Fq 'VSCODE_AB_RESPONSIVENESS stage=after_soak result=responsive' "$arm_log" &&
       grep -Fq 'VSCODE_AB_SHUTDOWN_OK' "$arm_log" &&
       grep -Fq 'NEXAOS_REAL_APP_WINDOW_OK' "$arm_log"; then
        printf 'VSCODE_AB_RESULT arm=%s result=PASS version=%s code_sha256=%s\n' \
            "$arm" "$APP_VERSION" "$APP_SHA256" | tee -a "$arm_log"
        return 0
    fi

    printf 'VSCODE_AB_RESULT arm=%s result=FAIL helper_exit=%s version=%s code_sha256=%s\n' \
        "$arm" "$status" "$APP_VERSION" "$APP_SHA256" | tee -a "$arm_log"
    return 1
}

prepare_prefix "$PREFIX_BASELINE"
prepare_prefix "$PREFIX_DIRECT_COMPOSITION"

BASELINE_STATUS=0
DIRECT_COMPOSITION_STATUS=0
run_arm "baseline" "$PREFIX_BASELINE" "$BASELINE_ARGS" || BASELINE_STATUS=$?
run_arm "disable-direct-composition" "$PREFIX_DIRECT_COMPOSITION" "$DIRECT_COMPOSITION_ARGS" || DIRECT_COMPOSITION_STATUS=$?

printf '\n=== VS Code DirectComposition A/B summary ===\n'
printf 'VS Code version: %s\nCode.exe SHA-256: %s\n' "$APP_VERSION" "$APP_SHA256"
printf 'Baseline status: %s\n' "$([[ "$BASELINE_STATUS" -eq 0 ]] && printf 'PASS' || printf 'FAIL')"
printf 'Flag arm status: %s\n' "$([[ "$DIRECT_COMPOSITION_STATUS" -eq 0 ]] && printf 'PASS' || printf 'FAIL')"
printf 'Diagnostics: %s\n' "$LOG_DIR"
if [[ "$BASELINE_STATUS" -ne 0 && "$DIRECT_COMPOSITION_STATUS" -eq 0 ]]; then
    printf 'VSCODE_AB_COMPARISON=potential-improvement baseline=FAIL flag=PASS\n'
elif [[ "$BASELINE_STATUS" -eq 0 && "$DIRECT_COMPOSITION_STATUS" -ne 0 ]]; then
    printf 'VSCODE_AB_COMPARISON=potential-regression baseline=PASS flag=FAIL\n'
elif [[ "$BASELINE_STATUS" -eq 0 && "$DIRECT_COMPOSITION_STATUS" -eq 0 ]]; then
    printf 'VSCODE_AB_COMPARISON=both-functional baseline=PASS flag=PASS\n'
else
    printf 'VSCODE_AB_COMPARISON=no-observed-fix baseline=FAIL flag=FAIL\n'
fi
printf 'VSCODE_AB_COMPLETE: both arms executed; application outcomes are diagnostic evidence, not a weakened CI pass condition.\n'
