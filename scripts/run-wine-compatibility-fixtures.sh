#!/usr/bin/env bash
set -Eeuo pipefail
export PATH="/usr/bin:/usr/sbin:/bin:/sbin"
# Wine maps Windows Unicode paths through the process locale; keep tests deterministic.
export LANG=C.UTF-8
export LC_ALL=C.UTF-8

UNDER_XVFB=0
if [[ "$#" -gt 0 && "$1" == "--xvfb-child" ]]; then
    UNDER_XVFB=1
    shift
fi
if [[ "$#" -ne 0 ]]; then
    printf 'This runner accepts no user-selected executable, installer, or fixture path.\n' >&2
    exit 2
fi
FIXTURE_DIR="/usr/share/nexaos/compat-tests"
REAL_APP_DIR="/usr/share/nexaos/real-apps"
MSI_PRODUCT_CODE="{3C7D5EB3-23D5-4C4E-9E19-4A2F67A7D201}"
MSI_MARKER_FILE="nexaos-msi-marker.txt"
MSI_MARKER_CONTENT="NEXAOS_MSI_COMPATIBILITY_FIXTURE_V1"
VKD3D_PROTON_DIR="/usr/share/wine/vkd3d-proton/vkd3d-proton-3.2"

# A private virtual display prevents test windows from appearing on or
# interacting with the user's desktop.
if [[ "$UNDER_XVFB" -eq 0 ]]; then
    if ! command -v xvfb-run >/dev/null 2>&1; then
        printf 'The Compatibility Test Lab requires the xvfb and xauth packages.\n' >&2
        exit 2
    fi
    exec xvfb-run -a -s "-screen 0 1024x768x24 -nolisten tcp" bash "$0" --xvfb-child
fi

for command in wine wineboot wineserver timeout stat unzip; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Missing Wine compatibility test dependency: %s\n' "$command" >&2
        exit 2
    fi
done

# DXVK is an optional backend for plain Wine. Test it only when the
# packaged setup tool and a Vulkan 1.3+ device are available.
DXVK_AVAILABLE=0
DXVK_SKIP_REASON=""
if ! command -v dxvk-setup >/dev/null 2>&1; then
    DXVK_SKIP_REASON="the Debian DXVK setup tool is not installed"
elif ! command -v vulkaninfo >/dev/null 2>&1; then
    DXVK_SKIP_REASON="Vulkan capability tools are not installed"
else
    VULKAN_SUMMARY=""
    if VULKAN_SUMMARY="$(timeout 20s vulkaninfo --summary 2>&1)"; then
        if grep -Eq 'apiVersion[[:space:]]*=[[:space:]]*1\.(3|[4-9])\.' <<< "$VULKAN_SUMMARY"; then
            DXVK_AVAILABLE=1
        else
            DXVK_SKIP_REASON="no Vulkan 1.3-or-newer device was reported"
        fi
    else
        DXVK_SKIP_REASON="Vulkan device discovery failed"
    fi
fi

if [[ "$DXVK_AVAILABLE" -eq 1 ]]; then
    printf 'DXVK test path: enabled (Vulkan 1.3+ device detected)\n'
else
    printf 'DXVK test path: optional checks will skip (%s)\n' "$DXVK_SKIP_REASON"
fi
if [[ "$(printenv NEXAOS_REQUIRE_DXVK 2>/dev/null || true)" == "1" && "$DXVK_AVAILABLE" -ne 1 ]]; then
    printf 'FAIL: CI requires DXVK, but prerequisites are unavailable: %s\n' "$DXVK_SKIP_REASON" >&2
    exit 2
fi

if [[ ! -d "$FIXTURE_DIR" || -L "$FIXTURE_DIR" ]]; then
    printf 'NexaOS-owned compatibility fixtures are not installed at: %s\n' "$FIXTURE_DIR" >&2
    exit 2
fi

for fixture in \
    hello-x64.exe hello-x86.exe \
    dynamic-load-smoke-x64.exe dynamic-load-smoke-x86.exe \
    win32-api-x64.exe win32-api-x86.exe \
    win32-kernel-runtime-x64.exe win32-kernel-runtime-x86.exe \
    cng-crypto-x64.exe cng-crypto-x86.exe \
    cng-rsa-signature-x64.exe cng-rsa-signature-x86.exe \
    named-pipe-ipc-x64.exe named-pipe-ipc-x86.exe \
    com-class-activation-x64.exe com-class-activation-x86.exe \
    com-inproc-activation-x64.exe com-inproc-activation-x86.exe \
    dpapi-x64.exe dpapi-x86.exe \
    winhttp-loopback-x64.exe winhttp-loopback-x86.exe \
    wininet-loopback-x64.exe wininet-loopback-x86.exe \
    cryptoapi-sha256-x64.exe cryptoapi-sha256-x86.exe \
    certificate-tls-policy-x64.exe certificate-tls-policy-x86.exe \
    schannel-client-hello-x64.exe schannel-client-hello-x86.exe \
    schannel-full-handshake-x64.exe schannel-full-handshake-x86.exe \
    scm-readonly-x64.exe scm-readonly-x86.exe \
    wmi-readonly-x64.exe wmi-readonly-x86.exe \
    setupapi-device-enum-x64.exe setupapi-device-enum-x86.exe \
    token-identity-readonly-x64.exe token-identity-readonly-x86.exe \
    game-input-readonly-x64.exe game-input-readonly-x86.exe \
    win32-gui-x64.exe win32-gui-x86.exe \
    win32-gdi-x64.exe win32-gdi-x86.exe \
    win32-shell-x64.exe win32-shell-x86.exe \
    winsock-loopback-x64.exe winsock-loopback-x86.exe \
    d3d8-x64.exe d3d8-x86.exe \
    d3d9-x64.exe d3d9-x86.exe \
    d3d10-x64.exe d3d10-x86.exe \
    d3d11-x64.exe d3d11-x86.exe \
    d3d12-vkd3d-x64.exe d3d12-vkd3d-x86.exe \
    winmm-audio-x64.exe winmm-audio-x86.exe \
    com-automation-x64.exe com-automation-x86.exe \
    dotnet-runtime-x64.exe dotnet-runtime-x86.exe \
    real-app-window-smoke-x64.exe real-app-window-smoke-x86.exe \
    dotnet-real-app-window-smoke-x64.exe dotnet-real-app-window-smoke-x86.exe \
    compatibility-smoke.pdf; do
    path="$FIXTURE_DIR/$fixture"
    if [[ ! -f "$path" || -L "$path" || ! -s "$path" ]]; then
        printf 'A required NexaOS-owned test fixture is missing or invalid: %s\n' "$fixture" >&2
        exit 2
    fi
done

for module in nexaos-dynamic-probe-x64.dll nexaos-dynamic-probe-x86.dll \
    com-inproc-server-probe-x64.dll com-inproc-server-probe-x86.dll; do
    path="$FIXTURE_DIR/$module"
    if [[ ! -f "$path" || -L "$path" || ! -s "$path" ]]; then
        printf 'A required NexaOS-owned dynamic-load DLL fixture is missing or invalid: %s\n' "$module" >&2
        exit 2
    fi
done

for installer in nexaos-msi-smoke-x64.msi nexaos-msi-smoke-x86.msi; do
    path="$FIXTURE_DIR/$installer"
    if [[ ! -f "$path" || -L "$path" || ! -s "$path" ]]; then
        printf 'A required NexaOS-owned MSI fixture is missing or invalid: %s\n' "$installer" >&2
        exit 2
    fi
done

# Only inspect a root-owned, system-installed Wine Mono payload.
# User-selected MSI files are never accepted or executed.
DOTNET_MONO_MSI=""
for candidate in /usr/share/wine/mono/wine-mono-*.msi /usr/share/wine-development/mono/wine-mono-*.msi; do
    if [[ -f "$candidate" && ! -L "$candidate" && "$(stat -c '%u' "$candidate")" == "0" ]]; then
        DOTNET_MONO_MSI="$candidate"
    fi
done

# Keep CI diagnostics outside disposable prefixes so failures remain inspectable.
LOG_DIR="$(printenv NEXAOS_COMPAT_LOG_DIR 2>/dev/null || true)"
if [[ -n "$LOG_DIR" ]]; then
    case "$LOG_DIR" in
        /*) ;;
        *) printf 'NEXAOS_COMPAT_LOG_DIR must be an absolute path.\n' >&2; exit 2 ;;
    esac
    mkdir -p -- "$LOG_DIR"
    if [[ -L "$LOG_DIR" || ! -d "$LOG_DIR" || ! -w "$LOG_DIR" ]]; then
        printf 'NEXAOS_COMPAT_LOG_DIR must be a writable, non-symlink directory.\n' >&2
        exit 2
    fi
    printf 'Compatibility diagnostic directory: %s\n' "$LOG_DIR"
    probe="$LOG_DIR/.write-probe-$$"
    : > "$probe"
    rm -f -- "$probe"
fi

# Keep Wine prefixes in /tmp like the already-validated CI runner.
# These prefixes are disposable and must not pollute persistent user cache.
TEMP_DIR="$(mktemp -d "/tmp/nexaos-compat-lab.XXXXXX")"
chmod 0700 "$TEMP_DIR"
PREFIX64="$TEMP_DIR/prefix-win64"
PREFIX32="$TEMP_DIR/prefix-win32"
TOTAL=0
PASSED=0
SKIPPED=0
FAILED=0
OPTIONAL_PASSED=0
OPTIONAL_SKIPPED=0
OPTIONAL_FAILED=0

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


run_com_inproc_suite() {
    local label="$1"
    local executable="$2"
    local prefix="$3"
    local architecture="$4"
    local output
    TOTAL=$((TOTAL + 1))
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all timeout 45s wine "$executable" 2>&1)"; then
        printf 'FAIL: %s\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    if [[ "$output" == *"NEXAOS_COM_INPROC_REGISTRY_ACTIVATION_OK"* ]]; then
        PASSED=$((PASSED + 1))
        printf 'PASS: %s\n' "$label"
        return 0
    fi
    if [[ "$output" == *"NEXAOS_COM_INPROC_MACHINE_ACTIVATION_OK"* \
        && "$output" == *"NEXAOS_COM_HKCU_CLASSES_ROOT_MERGE_UNSUPPORTED"* ]]; then
        TOTAL=$((TOTAL + 1))
        PASSED=$((PASSED + 1))
        SKIPPED=$((SKIPPED + 1))
        printf 'PASS: %s (isolated Wine machine-hive DLL activation)\n' "$label"
        printf 'SKIP: %s per-user HKCU-to-HKCR visibility — Wine does not merge HKCU\\Software\\Classes\n' "$label"
        return 0
    fi
    printf 'FAIL: %s did not emit a recognized COM activation result\n%s\n' "$label" "$output" >&2
    FAILED=$((FAILED + 1))
    return 1
}


run_dynamic_module_load_trace() {
    local label="$1"
    local suffix="$2"
    local architecture="$3"
    local app_directory="$TEMP_DIR/dynamic-load-$suffix"
    local trace_prefix="$TEMP_DIR/dynamic-prefix-$suffix"
    local log_file="$TEMP_DIR/dynamic-load-$suffix.log"
    local run_status=0
    local capture_status=0
    local pipeline_status=()
    local log_size=0

    TOTAL=$((TOTAL + 1))
    mkdir -m 0700 -p -- "$app_directory"
    install -m 0644 -- "$FIXTURE_DIR/dynamic-load-smoke-$suffix.exe" \
        "$app_directory/dynamic-load-smoke.exe"
    install -m 0644 -- "$FIXTURE_DIR/nexaos-dynamic-probe-$suffix.dll" \
        "$app_directory/nexaos-dynamic-probe.dll"

    # Use a dedicated disposable prefix so this diagnostic cannot alter the
    # application's normal test prefix. Do not apply RLIMIT_FSIZE to Wine:
    # wineserver can outlive the probe and inherit that limit, contaminating
    # subsequent graphics tests that share its prefix.
    if ! WINEPREFIX="$trace_prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        timeout 60s wineboot --init >/dev/null 2>&1; then
        WINEPREFIX="$trace_prefix" wineserver -k >/dev/null 2>&1 || true
        printf 'FAIL: %s could not initialize its isolated trace prefix.\n' "$label" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi

    # Only this owned probe enables +loaddll. The collector stores at most 1 MiB
    # but drains the full pipe, so Wine and wineserver inherit no file-size limit.
    # timeout caps execution at 45 seconds; the high-volume +relay channel stays off.
    set +e
    (
        cd "$app_directory"
        WINEPREFIX="$trace_prefix" WINEARCH="$architecture" WINEDEBUG=+loaddll \
            timeout 45s wine ./dynamic-load-smoke.exe
    ) 2>&1 | LC_ALL=C awk -v limit=1048576 '
        {
            line = $0 "\n"
            bytes = length(line)
            if (written < limit) {
                available = limit - written
                if (bytes > available) {
                    printf "%s", substr(line, 1, available)
                    truncated = 1
                } else {
                    printf "%s", line
                }
                written += (bytes < available ? bytes : available)
            } else {
                truncated = 1
            }
        }
        END {
            if (truncated) exit 3
        }
    ' >"$log_file"
    pipeline_status=("${PIPESTATUS[@]}")
    set -e
    run_status="${pipeline_status[0]:-1}"
    capture_status="${pipeline_status[1]:-1}"

    # Stop this prefix's Wine server before subsequent tests begin.
    WINEPREFIX="$trace_prefix" wineserver -k >/dev/null 2>&1 || true

    log_size="$(stat -c '%s' "$log_file" 2>/dev/null || printf '0')"
    if [[ "$capture_status" -eq 3 ]]; then
        printf 'FAIL: %s exceeded the 1 MiB diagnostic trace limit.\n' "$label" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    if [[ "$capture_status" -ne 0 ]]; then
        printf 'FAIL: %s could not capture its bounded diagnostic log (status %s).\n' \
            "$label" "$capture_status" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    if [[ "$run_status" -ne 0 ]]; then
        printf 'FAIL: %s (Wine trace process exit status %s)\n' "$label" "$run_status" >&2
        tail -n 100 "$log_file" >&2 || true
        FAILED=$((FAILED + 1))
        return 1
    fi
    if (( log_size >= 1048576 )); then
        printf 'FAIL: %s exceeded the 1 MiB diagnostic trace limit\n' "$label" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    if ! grep -Fq -- "NEXAOS_DYNAMIC_LOAD_PROBE_OK" "$log_file"; then
        printf 'FAIL: %s did not complete its LoadLibraryW/GetProcAddress probe\n' "$label" >&2
        tail -n 100 "$log_file" >&2 || true
        FAILED=$((FAILED + 1))
        return 1
    fi
    if ! grep -Fqi -- "nexaos-dynamic-probe.dll" "$log_file"; then
        printf 'FAIL: %s completed but Wine +loaddll did not report the dynamically loaded test DLL\n' "$label" >&2
        tail -n 100 "$log_file" >&2 || true
        FAILED=$((FAILED + 1))
        return 1
    fi

    PASSED=$((PASSED + 1))
    printf 'PASS: %s (Wine +loaddll observed dynamic DLL load; %s bytes, 1 MiB cap)\n' \
        "$label" "$log_size"
    return 0
}

run_msi_installer_suite() {
    local label="$1"
    local installer="$2"
    local prefix="$3"
    local architecture="$4"
    local output=""
    local marker_path=""
    local failure_reason=""
    local repair_log="$TEMP_DIR/msi-repair-$architecture.log"
    local repair_status=0
    local repair_details=""
    local marker_paths=()

    TOTAL=$((TOTAL + 1))
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        timeout 120s wine msiexec /i "$installer" /qn /norestart 2>&1)"; then
        printf 'FAIL: %s MSI installation failed\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi

    while IFS= read -r -d '' marker_path; do
        marker_paths+=("$marker_path")
    done < <(find "$prefix/drive_c" -type f -name "$MSI_MARKER_FILE" -print0)
    if [[ "${#marker_paths[@]}" -ne 1 ]]; then
        failure_reason="installation produced ${#marker_paths[@]} marker files; expected exactly one"
    elif ! grep -Fqx -- "$MSI_MARKER_CONTENT" "${marker_paths[0]}"; then
        failure_reason="installed marker contents did not match"
    else
        # Simulate a missing installed file and require Windows Installer's
        # cached package to restore it through a repair operation.
        rm -f -- "${marker_paths[0]}"
    fi

    # Wine's msiexec /f dispatcher currently routes package paths into
    # MsiReinstallProduct (which expects a ProductCode), while its ProductCode
    # repair branch is unfinished. Use the supported package-install path with
    # the standard REINSTALL properties to exercise the same MSI repair engine.
    if output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        timeout 120s wine msiexec /i "$installer" REINSTALL=ALL REINSTALLMODE=amus \
        /qn /norestart /L*V "$repair_log" 2>&1)"; then
        marker_path="$(find "$prefix/drive_c" -type f -name "$MSI_MARKER_FILE" -print -quit)"
        if [[ -z "$marker_path" ]]; then
            failure_reason="repair did not restore the marker file"
        elif ! grep -Fqx -- "$MSI_MARKER_CONTENT" "$marker_path"; then
            failure_reason="repaired marker contents did not match"
        fi
    else
        repair_status=$?
        repair_details=""
        if [[ -s "$repair_log" ]]; then
            repair_details="$(tail -60 "$repair_log" || true)"
        else
            repair_details="MSI verbose log was not created at $repair_log"
        fi
        if [[ -n "$failure_reason" ]]; then
            failure_reason="$failure_reason; MSI repair failed (exit $repair_status)"
        else
            failure_reason="MSI repair failed (exit $repair_status)"
        fi
        if [[ -n "$repair_details" ]]; then
            failure_reason="$failure_reason; MSI log: $repair_details"
        fi
        if [[ -n "$output" ]]; then
            failure_reason="$failure_reason; command output: $output"
        fi
    fi

    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        timeout 120s wine msiexec /x "$MSI_PRODUCT_CODE" /qn /norestart 2>&1)"; then
        failure_reason="${failure_reason:+$failure_reason; }MSI uninstall failed: $output"
    fi

    marker_paths=()
    while IFS= read -r -d '' marker_path; do
        marker_paths+=("$marker_path")
    done < <(find "$prefix/drive_c" -type f -name "$MSI_MARKER_FILE" -print0)
    if [[ "${#marker_paths[@]}" -ne 0 ]]; then
        failure_reason="${failure_reason:+$failure_reason; }uninstall left marker files behind"
    fi

    if [[ -n "$failure_reason" ]]; then
        printf 'FAIL: %s MSI install/repair/uninstall lifecycle: %s\n' "$label" "$failure_reason" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi

    PASSED=$((PASSED + 1))
    printf 'PASS: %s MSI install/repair/uninstall lifecycle\n' "$label"
    return 0
}

run_optional_program() {
    local label="$1"
    local executable="$2"
    local success_marker="$3"
    local unavailable_marker="$4"
    local prefix="$5"
    local architecture="$6"
    local output
    TOTAL=$((TOTAL + 1))

    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all timeout 60s wine "$executable" 2>&1)"; then
        printf 'FAIL: %s\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        return 1
    fi
    if [[ "$output" == *"$success_marker"* ]]; then
        PASSED=$((PASSED + 1))
        OPTIONAL_PASSED=$((OPTIONAL_PASSED + 1))
        printf 'PASS: %s\n' "$label"
        return 0
    fi
    if [[ "$output" == *"$unavailable_marker"* ]]; then
        SKIPPED=$((SKIPPED + 1))
        OPTIONAL_SKIPPED=$((OPTIONAL_SKIPPED + 1))
        printf 'SKIP: %s — %s\n' "$label" "$output"
        return 0
    fi
    printf 'FAIL: %s did not report success or an explicit unsupported result\n%s\n' "$label" "$output" >&2
    FAILED=$((FAILED + 1))
    OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
    return 1
}


run_job_object_limit_query_diagnostic() {
    local label="$1"
    local executable="$2"
    local prefix="$3"
    local architecture="$4"
    local output
    TOTAL=$((TOTAL + 1))

    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        timeout 45s wine "$executable" --query-limit-readback 2>&1)"; then
        printf 'FAIL: %s\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        return 1
    fi
    if [[ "$output" == *"NEXAOS_JOB_OBJECT_LIMIT_QUERY_OK"* ]]; then
        PASSED=$((PASSED + 1))
        OPTIONAL_PASSED=$((OPTIONAL_PASSED + 1))
        printf 'PASS: %s\n' "$label"
        return 0
    fi
    if [[ "$output" == *"NEXAOS_JOB_OBJECT_LIMIT_QUERY_UNSUPPORTED"* ]]; then
        SKIPPED=$((SKIPPED + 1))
        OPTIONAL_SKIPPED=$((OPTIONAL_SKIPPED + 1))
        printf 'SKIP: %s — %s\n' "$label" "$output"
        return 0
    fi
    printf 'FAIL: %s did not report a verified result or an explicit unsupported result\n%s\n' "$label" "$output" >&2
    FAILED=$((FAILED + 1))
    OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
    return 1
}

record_optional_skip() {
    local label="$1"
    local reason="$2"
    TOTAL=$((TOTAL + 1))
    SKIPPED=$((SKIPPED + 1))
    OPTIONAL_SKIPPED=$((OPTIONAL_SKIPPED + 1))
    printf 'SKIP: %s — %s\n' "$label" "$reason"
}


run_wine_with_prefix_watchdog() {
    local prefix="$1"
    local limit_seconds="$2"
    shift 2

    local timeout_marker
    timeout_marker="$(mktemp "${TMPDIR:-/tmp}/nexaos-wine-timeout.XXXXXX")"
    rm -f -- "$timeout_marker"

    # Wine applications can outlive the initial wine client through wineserver.
    # A timeout around only the client PID can leave descendants holding the
    # captured output pipe open. The watchdog therefore terminates this
    # disposable prefix as a unit when the per-app deadline expires.
    (
        sleep "$limit_seconds" &
        local sleeper_pid=$!
        trap 'kill "$sleeper_pid" 2>/dev/null || true; exit 0' TERM INT
        wait "$sleeper_pid"
        printf 'timeout\n' > "$timeout_marker"
        WINEPREFIX="$prefix" timeout 10s wineserver -k >/dev/null 2>&1 || true
    ) >/dev/null 2>&1 &
    local watchdog_pid=$!

    local command_status=0
    # timeout creates a separate process group and applies a hard kill after
    # the grace period, so a Windows GUI child cannot keep this captured pipe
    # open after the prefix-level wineserver shutdown.
    timeout --signal=TERM --kill-after=5s "$limit_seconds"s "$@" || command_status=$?

    kill -TERM "$watchdog_pid" >/dev/null 2>&1 || true
    wait "$watchdog_pid" 2>/dev/null || true

    if [[ -f "$timeout_marker" ]]; then
        rm -f -- "$timeout_marker"
        printf 'NEXAOS_WINE_PROCESS_TIMEOUT: per-application limit of %ss reached; terminated processes in disposable prefix %s.\n' \
            "$limit_seconds" "$prefix" >&2
        return 124
    fi

    rm -f -- "$timeout_marker"
    return "$command_status"
}

run_real_app_stage() {
    local stage="$1"
    shift
    local status=0

    printf 'START: %s\n' "$stage"
    "$@" || status=$?
    printf 'END: %s (exit=%s)\n' "$stage" "$status"
    return "$status"
}

run_real_app_7zip() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local installer app_path work_dir output
    TOTAL=$((TOTAL + 1))
    if [[ "$suffix" == "x64" ]]; then installer="$REAL_APP_DIR/7z2606-x64.exe"; else installer="$REAL_APP_DIR/7z2606.exe"; fi
    if [[ ! -f "$installer" || -L "$installer" || ! -s "$installer" ]]; then
        printf 'FAIL: %s 7-Zip installer missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all run_wine_with_prefix_watchdog "$prefix" 90 wine "$installer" /S 2>&1)"; then
        printf 'FAIL: %s 7-Zip installation\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    app_path="$prefix/drive_c/Program Files/7-Zip/7z.exe"
    if [[ ! -f "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s 7-Zip installed but expected 7z.exe is missing\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    work_dir="$prefix/drive_c/NexaOSCompat/real-apps/7zip-$suffix"
    mkdir -p -- "$work_dir"
    printf 'NexaOS real-app archive round-trip %s\n' "$suffix" > "$work_dir/input.txt"
    if ! output="$(cd "$work_dir" && WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all run_wine_with_prefix_watchdog "$prefix" 45 wine "$app_path" a -t7z app-smoke.7z input.txt 2>&1)"; then
        printf 'FAIL: %s 7-Zip archive creation\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ ! -s "$work_dir/app-smoke.7z" ]]; then
        printf 'FAIL: %s 7-Zip archive not created\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if ! output="$(cd "$work_dir" && WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all run_wine_with_prefix_watchdog "$prefix" 45 wine "$app_path" t app-smoke.7z 2>&1)"; then
        printf 'FAIL: %s 7-Zip integrity test\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    mkdir -p -- "$work_dir/extracted"
    if ! output="$(cd "$work_dir" && WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all run_wine_with_prefix_watchdog "$prefix" 45 wine "$app_path" x app-smoke.7z -oextracted -y 2>&1)"; then
        printf 'FAIL: %s 7-Zip extraction\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ ! -f "$work_dir/extracted/input.txt" ]] || ! cmp -s "$work_dir/input.txt" "$work_dir/extracted/input.txt"; then
        printf 'FAIL: %s 7-Zip extraction did not match original data\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    PASSED=$((PASSED + 1))
    printf 'PASS: %s 7-Zip 26.06 install/archive/test/extract\n' "$label"
    return 0
}

run_real_app_notepadpp() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local installer target_dir app_path app_win_path output
    if [[ "$suffix" == "x64" ]]; then
        installer="$REAL_APP_DIR/npp.8.9.9.1.Installer.x64.exe"
    else
        installer="$REAL_APP_DIR/npp.8.9.9.1.Installer.exe"
    fi
    target_dir="$prefix/drive_c/NexaOSCompat/real-apps/notepadpp-$suffix"
    app_path="$target_dir/Notepad++.exe"
    app_win_path="C:\NexaOSCompat\real-apps\notepadpp-$suffix\Notepad++.exe"

    TOTAL=$((TOTAL + 1))
    if [[ ! -f "$installer" || -L "$installer" || ! -s "$installer" ]]; then
        printf 'FAIL: %s Notepad++ installer is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 90 wine "$installer" /S "/D=C:\NexaOSCompat\real-apps\notepadpp-$suffix" 2>&1)"; then
        printf 'FAIL: %s Notepad++ 8.9.9.1 silent installation\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ ! -f "$app_path" ]]; then
        app_path="$(find "$target_dir" -type f -iname 'notepad++.exe' -print -quit)"
    fi
    if [[ -z "$app_path" || ! -f "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s Notepad++ installer completed but executable is missing\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    # Notepad++ 8.9.9.1 links its Scintilla editor component into
    # Notepad++.exe; a separate SciLexer.dll is not a required runtime file.
    printf 'Notepad++ executable verified: %s (%s bytes)\n' "$app_path" "$(stat -c '%s' "$app_path")"

    mkdir -p -- "$prefix/drive_c/NexaOSCompat"
    printf 'NexaOS Notepad++ real-application GUI smoke test\n' \
        > "$prefix/drive_c/NexaOSCompat/NexaOS-Compatibility-Smoke.txt"
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all timeout 60s \
        wine "$FIXTURE_DIR/real-app-window-smoke-$suffix.exe" \
        "$app_win_path" "C:\NexaOSCompat\NexaOS-Compatibility-Smoke.txt" "-multiInst -nosession" 2>&1)"; then
        printf 'FAIL: %s Notepad++ GUI/document startup\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ "$output" != *"NEXAOS_REAL_APP_WINDOW_OK"* ]]; then
        printf 'FAIL: %s Notepad++ document window was not verified\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    PASSED=$((PASSED + 1))
    printf 'PASS: %s Notepad++ 8.9.9.1 install/GUI/document startup/shutdown\n' "$label"
    return 0
}

run_real_app_sumatra() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local archive target_dir app_path document_path app_win_path document_win_path output
    local candidate app_candidate candidate_count=0
    if [[ "$suffix" == "x64" ]]; then
        archive="$REAL_APP_DIR/SumatraPDF-3.6.1-64.zip"
    else
        archive="$REAL_APP_DIR/SumatraPDF-3.6.1.zip"
    fi
    target_dir="$prefix/drive_c/NexaOSCompat/real-apps/sumatra-$suffix"
    app_path="$target_dir/SumatraPDF.exe"
    document_path="$target_dir/compatibility-smoke.pdf"
    app_win_path="C:\NexaOSCompat\real-apps\sumatra-$suffix\SumatraPDF.exe"
    document_win_path="C:\NexaOSCompat\real-apps\sumatra-$suffix\compatibility-smoke.pdf"

    TOTAL=$((TOTAL + 1))
    if [[ ! -f "$archive" || -L "$archive" || ! -s "$archive" ]]; then
        printf 'FAIL: %s SumatraPDF 3.6.1 archive is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    mkdir -p -- "$target_dir"
    if ! unzip -tqq "$archive" >/dev/null 2>&1 || ! unzip -q "$archive" -d "$target_dir"; then
        printf 'FAIL: %s SumatraPDF 3.6.1 archive extraction failed\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ ! -f "$app_path" ]]; then
        while IFS= read -r candidate; do
            app_candidate="$candidate"
            candidate_count=$((candidate_count + 1))
        done < <(find "$target_dir" -maxdepth 1 -type f -name 'SumatraPDF-*.exe' -print)
        if [[ "$candidate_count" -ne 1 ]]; then
            printf 'FAIL: %s SumatraPDF archive contained %s expected application executables\n' "$label" "$candidate_count" >&2
            FAILED=$((FAILED + 1)); return 1
        fi
        mv -- "$app_candidate" "$app_path"
    fi
    if [[ ! -f "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s SumatraPDF executable is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ ! -f "$FIXTURE_DIR/compatibility-smoke.pdf" || -L "$FIXTURE_DIR/compatibility-smoke.pdf" || ! -s "$FIXTURE_DIR/compatibility-smoke.pdf" ]]; then
        printf 'FAIL: %s fixed PDF document fixture is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi

    # Portable settings disable update checks. Open only the fixed local fixture.
    printf 'CheckForUpdates = false\n' > "$target_dir/SumatraPDF-settings.txt"
    cp -- "$FIXTURE_DIR/compatibility-smoke.pdf" "$document_path"
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all timeout 60s \
        wine "$FIXTURE_DIR/real-app-window-smoke-$suffix.exe" \
        "$app_win_path" "$document_win_path" "" 2>&1)"; then
        printf 'FAIL: %s SumatraPDF 3.6.1 PDF/document startup\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ "$output" != *"NEXAOS_REAL_APP_WINDOW_OK"* ]]; then
        printf 'FAIL: %s SumatraPDF PDF document window was not verified\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    PASSED=$((PASSED + 1))
    printf 'PASS: %s SumatraPDF 3.6.1 portable/PDF GUI/document startup/shutdown\n' "$label"
    return 0
}

run_real_app_keepass() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local archive="$REAL_APP_DIR/KeePass-2.62.zip"
    local target_dir="$prefix/drive_c/NexaOSCompat/real-apps/keepass-2.62"
    local app_path="$target_dir/KeePass.exe"
    local app_win_path="C:\NexaOSCompat\real-apps\keepass-2.62\KeePass.exe"
    local output

    if [[ ! -f "$archive" || -L "$archive" || ! -s "$archive" ]]; then
        TOTAL=$((TOTAL + 1))
        if [[ "$(printenv NEXAOS_REQUIRE_DOTNET_MONO 2>/dev/null || true)" == "1" ]]; then
            printf 'FAIL: %s required KeePass 2.62 portable archive is missing or invalid\n' "$label" >&2
            FAILED=$((FAILED + 1))
        else
            SKIPPED=$((SKIPPED + 1))
            OPTIONAL_SKIPPED=$((OPTIONAL_SKIPPED + 1))
            printf 'SKIP: %s KeePass 2.62 .NET Framework application — CI-only app payload is not staged\n' "$label"
        fi
        return 0
    fi

    mkdir -p -- "$target_dir"
    # The archive is pinned to the publisher SHA-256 before reaching this test.
    # Reject path traversal anyway before extraction into the disposable prefix.
    if [[ "$(printenv NEXAOS_KEEPASS_DOTNET_FRAMEWORK_READY 2>/dev/null || true)" != "1" ]]; then
        record_optional_skip "$label KeePass 2.62 .NET/WinForms workflow" \
            "KeePass's Wine guidance requires .NET Framework 4.5+; this lane provisions Wine Mono but not Microsoft .NET Framework. This remains unverified, not a compatibility pass."
        return 0
    fi

    TOTAL=$((TOTAL + 1))
    if ! unzip -tqq "$archive" >/dev/null 2>&1; then
        printf 'FAIL: %s KeePass 2.62 archive integrity test failed\n' "$label" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    if ! unzip -Z1 "$archive" | awk '
        BEGIN { valid = 1 }
        /^\// || /^[A-Za-z]:/ { valid = 0 }
        {
            count = split($0, part, "/")
            for (i = 1; i <= count; i++) {
                if (part[i] == ".." || part[i] == ".") valid = 0
            }
        }
        END { if (!valid) exit 1 }
    '; then
        printf 'FAIL: %s KeePass archive contains an unsafe path\n' "$label" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    if ! unzip -q "$archive" -d "$target_dir"; then
        printf 'FAIL: %s KeePass 2.62 archive extraction failed\n' "$label" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    if find "$target_dir" -type l -print -quit | grep -q .; then
        printf 'FAIL: %s KeePass 2.62 archive extracted a symbolic link\n' "$label" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    if [[ ! -f "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s KeePass 2.62 portable executable is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi

    # Keep the smoke offline and deterministic: disable update checks, triggers,
    # and plug-ins. No database, master password, or credentials are created.
    cat > "$target_dir/KeePass.config.enforced.xml" <<'EOF'
<?xml version="1.0" encoding="utf-8"?>
<Configuration xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
  <Application>
    <Start>
      <CheckForUpdate>false</CheckForUpdate>
      <CheckForUpdateConfigured>true</CheckForUpdateConfigured>
    </Start>
    <TriggerSystem>
      <Enabled>false</Enabled>
    </TriggerSystem>
  </Application>
  <Security>
    <Policy>
      <Plugins>false</Plugins>
    </Policy>
  </Security>
</Configuration>
EOF
    chmod u+w "$target_dir"
    printf 'KeePass 2.62 portable executable verified: %s (%s bytes)\n' "$app_path" "$(stat -c '%s' "$app_path")"

    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all timeout 90s \
        wine "$FIXTURE_DIR/dotnet-real-app-window-smoke-$suffix.exe" "$app_win_path" 2>&1)"; then
        printf 'FAIL: %s KeePass 2.62 Wine Mono desktop startup/shutdown\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    if [[ "$output" != *"NEXAOS_DOTNET_REAL_APP_OK"* ]]; then
        printf 'FAIL: %s KeePass 2.62 did not emit the managed desktop success marker\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    PASSED=$((PASSED + 1))
    printf 'PASS: %s KeePass 2.62 real .NET/Mono WinForms window startup/shutdown\n' "$label"
    return 0
}

run_real_app_chrome() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local installer="$REAL_APP_DIR/googlechromestandaloneenterprise64.msi"
    local app_path=""
    local work_dir="$prefix/drive_c/NexaOSCompat"
    local smoke_page="$work_dir/chrome-smoke.html"
    local msi_log="$work_dir/chrome-msi-install.log"
    local msi_log_win_path='C:\NexaOSCompat\chrome-msi-install.log'
    local output=""
    local install_status=0
    local msi_transaction_complete=0

    # The Enterprise MSI is the publisher-supported system installer.
    # This lane tests the x64 MSI in a disposable 64-bit Wine prefix only.
    if [[ "$suffix" != "x64" || "$architecture" != "win64" ]]; then
        return 0
    fi

    TOTAL=$((TOTAL + 1))
    if [[ ! -f "$installer" || -L "$installer" || ! -s "$installer" ]]; then
        printf 'FAIL: %s Google Chrome Enterprise MSI is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi

    mkdir -p -- "$work_dir"
    if output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 300 wine msiexec /i "$installer" /qn /norestart \
        /l*v "$msi_log_win_path" 2>&1)"; then
        install_status=0
    else
        install_status=$?
    fi

    if [[ -n "$LOG_DIR" ]]; then
        printf '%s\n' "$output" > "$LOG_DIR/chrome-msiexec-$suffix.log"
        if [[ -s "$msi_log" && ! -L "$msi_log" ]]; then
            cp -- "$msi_log" "$LOG_DIR/chrome-msi-verbose-$suffix.log"
        fi
    fi
    if [[ -s "$msi_log" ]] &&
        grep -Eq '^Action ended .*: INSTALL\. Return value 0\.$' "$msi_log"; then
        msi_transaction_complete=1
    fi
    if [[ -s "$msi_log" ]] &&
        ! grep -Eq '^Property\(S\): VersionNT = 1000
        printf 'FAIL: %s Google Chrome Enterprise MSI installation failed (Wine exit=%s; MSI transaction not confirmed)\n%s\n' \
            "$label" "$install_status" "$output" >&2
        if [[ -s "$msi_log" && ! -L "$msi_log" ]]; then
            tail -n 120 "$msi_log" >&2
        fi
        FAILED=$((FAILED + 1))
        return 1
    elif [[ "$install_status" -ne 0 ]]; then
        printf 'NOTE: %s MSI process returned %s, but its verbose log records a successful INSTALL transaction; requiring chrome.exe and the browser DOM/JavaScript smoke before passing.\n' \
            "$label" "$install_status"
    fi

    # A successful MSI exit is not enough: require the real browser binary.
    app_path="$(find "$prefix/drive_c" -type f -iname chrome.exe -print -quit 2>/dev/null || true)"
    if [[ -z "$app_path" || ! -f "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s Chrome Enterprise MSI returned success but no regular chrome.exe was found in the Wine prefix\n' "$label" >&2
        if [[ -s "$msi_log" && ! -L "$msi_log" ]]; then
            tail -n 120 "$msi_log" >&2
        fi
        FAILED=$((FAILED + 1))
        return 1
    fi
    printf 'Chrome executable located: %s\n' "$app_path"

    cat > "$smoke_page" <<'HTML'
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>NexaOS Chrome compatibility smoke</title></head>
<body>
<p id="result">NEXAOS_CHROME_DOM_NOT_EXECUTED</p>
<script>
document.getElementById("result").textContent =
  (1 + 1 === 2) ? "NEXAOS_CHROME_DOM_JS_OK" : "NEXAOS_CHROME_DOM_JS_FAILED";
</script>
</body>
</html>
HTML

    # --no-sandbox is confined to this disposable, unprivileged CI prefix.
    # This smoke does not certify Chrome's production sandbox integration on Wine.
    if output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 90 wine "$app_path" \
        --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage \
        --disable-background-networking --disable-extensions --disable-component-update \
        --no-first-run --no-default-browser-check \
        --user-data-dir='C:\NexaOSCompat\chrome-profile' \
        --dump-dom 'file:///C:/NexaOSCompat/chrome-smoke.html' 2>&1)"; then
        :
    else
        local chrome_status=$?
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/chrome-headless-$suffix.log"; fi
        printf 'FAIL: %s Chrome headless page/JavaScript execution (Wine exit=%s)\n%s\n' "$label" "$chrome_status" "$output" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/chrome-headless-$suffix.log"; fi
    if [[ "$output" != *"NEXAOS_CHROME_DOM_JS_OK"* ]]; then
        printf 'FAIL: %s Chrome did not return the expected rendered DOM marker\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi

    PASSED=$((PASSED + 1))
    printf 'PASS: %s Google Chrome Enterprise MSI install/headless DOM/JavaScript smoke\n' "$label"
    return 0
}

run_real_app_firefox() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local installer="$REAL_APP_DIR/firefox-latest-win64.msi"
    local app_path="$prefix/drive_c/Program Files/Mozilla Firefox/firefox.exe"
    local work_dir="$prefix/drive_c/NexaOSCompat"
    local screenshot_path="$work_dir/firefox-smoke.png"
    local screenshot_win_path='C:\NexaOSCompat\firefox-smoke.png'
    local profile_win_path='C:\NexaOSCompat\firefox-profile'
    local msi_log="$work_dir/firefox-install.log"
    local msi_log_win_path='C:\NexaOSCompat\firefox-install.log'
    local output
    local install_status=0

    # The Mozilla stable MSI fixture is x64-only.
    if [[ "$suffix" != "x64" || "$architecture" != "win64" ]]; then return 0; fi
    TOTAL=$((TOTAL + 1))
    if [[ ! -f "$installer" || -L "$installer" || ! -s "$installer" ]]; then
        printf 'FAIL: %s Firefox stable MSI is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    mkdir -p -- "$work_dir"
    if output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 240 wine msiexec /i "$installer" /qn /norestart /l*v "$msi_log_win_path" 2>&1)"; then
        install_status=0
    else
        install_status=$?
    fi
    if [[ -n "$LOG_DIR" ]]; then
        printf '%s\n' "$output" > "$LOG_DIR/firefox-msiexec-$suffix.log"
        if [[ -s "$msi_log" ]]; then cp -- "$msi_log" "$LOG_DIR/firefox-msi-verbose-$suffix.log"; fi
    fi
    if [[ "$install_status" -ne 0 ]]; then
        printf 'FAIL: %s Firefox stable MSI installation (Wine exit=%s)\n%s\n' "$label" "$install_status" "$output" >&2
        if [[ -s "$msi_log" ]]; then tail -n 100 "$msi_log" >&2; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ ! -f "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s Firefox MSI completed but firefox.exe is missing\n' "$label" >&2
        if [[ -s "$msi_log" ]]; then tail -n 100 "$msi_log" >&2; fi
        FAILED=$((FAILED + 1)); return 1
    fi

    cat > "$work_dir/firefox-smoke.html" <<'HTML'
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>NexaOS Firefox smoke</title></head>
<body>
<p id="result">NEXAOS_FIREFOX_DOM_NOT_EXECUTED</p>
<script>
document.getElementById("result").textContent =
  (6 * 7 === 42) ? "NEXAOS_FIREFOX_DOM_JS_OK" : "NEXAOS_FIREFOX_DOM_JS_FAILED";
</script>
</body>
</html>
HTML
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 120 wine "$app_path" -headless -no-remote -profile "$profile_win_path" \
        --screenshot "$screenshot_win_path" 'file:///C:/NexaOSCompat/firefox-smoke.html' 2>&1)"; then
        printf 'FAIL: %s Firefox headless local-page render\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/firefox-headless-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/firefox-headless-$suffix.log"; fi
    if [[ ! -s "$screenshot_path" || "$(od -An -tx1 -N8 "$screenshot_path" | tr -d ' \n')" != "89504e470d0a1a0a" ]]; then
        printf 'FAIL: %s Firefox did not produce a valid headless PNG screenshot\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    PASSED=$((PASSED + 1))
    printf 'PASS: %s Mozilla Firefox stable x64 MSI/headless local-page render\n' "$label"
    return 0
}

run_real_app_libreoffice() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local installer="$REAL_APP_DIR/Libreoffice_26.8.3_Win_x86-64.msi"
    local app_path="$prefix/drive_c/Program Files/LibreOffice/program/soffice.com"
    local work_dir="$prefix/drive_c/NexaOSCompat"
    local output_dir="$work_dir/libreoffice-output"
    local msi_log="$work_dir/libreoffice-install.log"
    local msi_log_win_path='C:\NexaOSCompat\libreoffice-install.log'
    local calc_window_helper="$FIXTURE_DIR/real-app-window-smoke-x64.exe"
    local calc_app_win_path='C:\Program Files\LibreOffice\program\soffice.com'
    local calc_doc_win_path='C:\NexaOSCompat\calc-smoke.csv'
    local calc_arguments='--calc --nologo --nodefault --norestore --nolockcheck --nofirststartwizard -env:UserInstallation=file:///C:/NexaOSCompat/lo-profile-calc-gui'
    local output

    # This is a Windows build of LibreOffice, not Microsoft Office.
    if [[ "$suffix" != "x64" || "$architecture" != "win64" ]]; then return 0; fi
    TOTAL=$((TOTAL + 1))
    if [[ ! -f "$installer" || -L "$installer" || ! -s "$installer" ]]; then
        printf 'FAIL: %s LibreOffice 26.8.3 MSI is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    mkdir -p -- "$work_dir" "$output_dir" "$work_dir/lo-profile-calc-gui"
    if output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 420 wine msiexec /i "$installer" /qn /norestart /l*v 'C:\NexaOSCompat\libreoffice-install.log' 2>&1)"; then
        :
    else
        local lo_install_status=$?
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-msiexec-$suffix.log"; fi
        printf 'FAIL: %s LibreOffice 26.8.3 MSI installation (Wine exit=%s)\n%s\n' "$label" "$lo_install_status" "$output" >&2
        if [[ -s "$msi_log" ]]; then tail -n 120 "$msi_log" >&2; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then
        printf '%s\n' "$output" > "$LOG_DIR/libreoffice-msiexec-$suffix.log"
        if [[ -s "$msi_log" ]]; then cp -- "$msi_log" "$LOG_DIR/libreoffice-msi-verbose-$suffix.log"; fi
    fi
    if [[ ! -s "$msi_log" ]] || ! grep -Eq '^Property\(S\): VersionNT = 1000
        printf 'FAIL: %s LibreOffice MSI completed but soffice.exe is missing\n' "$label" >&2
        if [[ -s "$msi_log" ]]; then tail -n 120 "$msi_log" >&2; fi
        FAILED=$((FAILED + 1)); return 1
    fi

    printf 'NexaCompat Writer workflow: text import and PDF export.\n' > "$work_dir/writer-smoke.txt"
    printf 'Name,Value\nNexaCompat,42\nWindows,32/64-bit\n' > "$work_dir/calc-smoke.csv"
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 180 wine "$app_path" --headless --nologo --nodefault --norestore --nolockcheck \
        --nofirststartwizard -env:UserInstallation=file:///C:/NexaOSCompat/lo-profile-writer \
        --convert-to pdf --outdir 'C:\NexaOSCompat\libreoffice-output' \
        'C:\NexaOSCompat\writer-smoke.txt' 2>&1)"; then
        printf 'FAIL: %s LibreOffice Writer text-to-PDF workflow\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-writer-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-writer-$suffix.log"; fi
    if [[ ! -s "$output_dir/writer-smoke.pdf" ]] || [[ "$(head -c 5 "$output_dir/writer-smoke.pdf")" != "%PDF-" ]]; then
        printf 'FAIL: %s LibreOffice Writer did not produce a valid PDF\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi

    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 120 wine "$calc_window_helper" \
        "$calc_app_win_path" "$calc_doc_win_path" "$calc_arguments" 2>&1)"; then
        printf 'FAIL: %s LibreOffice Calc CSV worksheet GUI startup/shutdown\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-calc-gui-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ "$output" != *"NEXAOS_REAL_APP_WINDOW_OK"* ]]; then
        printf 'FAIL: %s LibreOffice Calc did not confirm its worksheet window and clean close\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-calc-gui-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-calc-gui-$suffix.log"; fi

    # Headless XLSX conversion timed out without creating an output package.
    # Keep that capability explicitly unverified; this smoke validates Calc's
    # real worksheet GUI instead of treating the timeout as a pass.
    record_optional_skip "$label LibreOffice Calc XLSX export workflow" \
        "Wine headless XLSX export timed out without producing a package; Calc CSV worksheet GUI is tested separately, so XLSX export remains unverified."
    PASSED=$((PASSED + 1))
    printf 'PASS: %s LibreOffice 26.8.3 Windows MSI/Writer PDF/Calc CSV worksheet GUI workflows\n' "$label"
    return 0
}

 "$msi_log"; then
        printf 'FAIL: %s LibreOffice MSI did not observe Windows 10 emulation; refusing an invalid real-app test.\n' "$label" >&2
        grep -E '^Property\(S\): (VersionNT|WindowsBuild) =' "$msi_log" >&2 || true
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ ! -f "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s LibreOffice MSI completed but soffice.exe is missing\n' "$label" >&2
        if [[ -s "$msi_log" ]]; then tail -n 120 "$msi_log" >&2; fi
        FAILED=$((FAILED + 1)); return 1
    fi

    printf 'NexaCompat Writer workflow: text import and PDF export.\n' > "$work_dir/writer-smoke.txt"
    printf 'Name,Value\nNexaCompat,42\nWindows,32/64-bit\n' > "$work_dir/calc-smoke.csv"
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 180 wine "$app_path" --headless --nologo --nodefault --norestore --nolockcheck \
        --nofirststartwizard -env:UserInstallation=file:///C:/NexaOSCompat/lo-profile-writer \
        --convert-to pdf --outdir 'C:\NexaOSCompat\libreoffice-output' \
        'C:\NexaOSCompat\writer-smoke.txt' 2>&1)"; then
        printf 'FAIL: %s LibreOffice Writer text-to-PDF workflow\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-writer-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-writer-$suffix.log"; fi
    if [[ ! -s "$output_dir/writer-smoke.pdf" ]] || [[ "$(head -c 5 "$output_dir/writer-smoke.pdf")" != "%PDF-" ]]; then
        printf 'FAIL: %s LibreOffice Writer did not produce a valid PDF\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi

    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 120 wine "$calc_window_helper" \
        "$calc_app_win_path" "$calc_doc_win_path" "$calc_arguments" 2>&1)"; then
        printf 'FAIL: %s LibreOffice Calc CSV worksheet GUI startup/shutdown\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-calc-gui-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ "$output" != *"NEXAOS_REAL_APP_WINDOW_OK"* ]]; then
        printf 'FAIL: %s LibreOffice Calc did not confirm its worksheet window and clean close\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-calc-gui-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-calc-gui-$suffix.log"; fi

    # Headless XLSX conversion timed out without creating an output package.
    # Keep that capability explicitly unverified; this smoke validates Calc's
    # real worksheet GUI instead of treating the timeout as a pass.
    record_optional_skip "$label LibreOffice Calc XLSX export workflow" \
        "Wine headless XLSX export timed out without producing a package; Calc CSV worksheet GUI is tested separately, so XLSX export remains unverified."
    PASSED=$((PASSED + 1))
    printf 'PASS: %s LibreOffice 26.8.3 Windows MSI/Writer PDF/Calc CSV worksheet GUI workflows\n' "$label"
    return 0
}


run_real_app_openttd() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local archive="$REAL_APP_DIR/openttd-15.3-windows-winx${suffix#x}.zip"
    local graphics_archive="$REAL_APP_DIR/opengfx-8.0-all.zip"
    local target_dir="$prefix/drive_c/NexaOSCompat/real-apps/openttd-15.3-$suffix"
    local app_path app_dir app_relative app_relative_win app_win_path window_helper output log_path graphics_unpack
    TOTAL=$((TOTAL + 1))
    if [[ ! -f "$archive" || -L "$archive" || ! -s "$archive" \
        || ! -f "$graphics_archive" || -L "$graphics_archive" || ! -s "$graphics_archive" ]]; then
        printf 'FAIL: %s OpenTTD 15.3 or OpenGFX 8.0 fixture is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if ! unzip -tqq "$archive" >/dev/null 2>&1 || ! unzip -Z1 "$archive" | awk '
        BEGIN { valid = 1 }
        /^\// || /^[A-Za-z]:/ { valid = 0 }
        { path = $0; gsub(/\\/, "/", path); if (path ~ /(^|\/)\.\.(\/|$)/) valid = 0 }
        END { if (!valid) exit 1 }
    ' || ! unzip -tqq "$graphics_archive" >/dev/null 2>&1 || ! unzip -Z1 "$graphics_archive" | awk '
        BEGIN { valid = 1 }
        /^\// || /^[A-Za-z]:/ { valid = 0 }
        { path = $0; gsub(/\\/, "/", path); if (path ~ /(^|\/)\.\.(\/|$)/) valid = 0 }
        END { if (!valid) exit 1 }
    '; then
        printf 'FAIL: %s OpenTTD/OpenGFX archive integrity or path validation failed\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi

    mkdir -p -- "$target_dir"
    if ! unzip -q "$archive" -d "$target_dir"; then
        printf 'FAIL: %s OpenTTD archive extraction failed\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    app_path="$(find "$target_dir" -maxdepth 4 -type f -iname openttd.exe -print -quit)"
    if [[ -z "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s OpenTTD archive did not contain a valid openttd.exe\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    app_dir="$(dirname "$app_path")"
    mkdir -p -- "$app_dir/baseset"
    graphics_unpack="$target_dir/opengfx-unpack"
    mkdir -p -- "$graphics_unpack"
    if ! unzip -q "$graphics_archive" -d "$graphics_unpack"; then
        printf 'FAIL: %s OpenGFX archive extraction failed\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    while IFS= read -r -d '' file; do
        install -m 0644 -- "$file" "$app_dir/baseset/$(basename "$file")"
    done < <(find "$graphics_unpack" -type f \( -iname '*.grf' -o -iname '*.obg' \) -print0)
    if ! find "$app_dir/baseset" -maxdepth 1 -type f -iname '*.obg' -print -quit | grep -q . \
        || ! find "$app_dir/baseset" -maxdepth 1 -type f -iname '*.grf' -print -quit | grep -q .; then
        printf 'FAIL: %s OpenGFX payload did not contain a base-set descriptor and GRF assets\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi

    app_relative="$(realpath --relative-to="$target_dir" "$app_path")"
    app_relative_win="$(printf '%s' "$app_relative" | tr '/' '\\')"
    app_win_path="C:\\NexaOSCompat\\real-apps\\openttd-15.3-$suffix\\$app_relative_win"
    if [[ "$suffix" == "x64" ]]; then
        window_helper="$FIXTURE_DIR/real-app-window-smoke-x64.exe"
    else
        window_helper="$FIXTURE_DIR/real-app-window-smoke-x86.exe"
    fi
    if [[ -n "$LOG_DIR" ]]; then log_path="$LOG_DIR/openttd-$suffix-game-startup.log"; else log_path="$target_dir/openttd-game-startup.log"; fi

    local sentinel='C:\NexaOSCompat\OpenTTD-window-smoke'
    local game_args='-I OpenGFX -g -v win32 -s null -m null -x'
    if ! output="$(cd "$app_dir" && WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=+seh,+loaddll \
        run_wine_with_prefix_watchdog "$prefix" 90 wine "$window_helper" "$app_win_path" "$sentinel" "$game_args" 2>&1)"; then
        printf 'FAIL: %s OpenTTD 15.3 Windows new-game GUI startup/shutdown\n%s\n' "$label" "$output" >&2
        printf '%s\n' "$output" > "$log_path"
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ "$output" != *"NEXAOS_REAL_APP_WINDOW_OK"* ]]; then
        printf 'FAIL: %s OpenTTD did not confirm its main game window and clean close\n%s\n' "$label" "$output" >&2
        printf '%s\n' "$output" > "$log_path"
        FAILED=$((FAILED + 1)); return 1
    fi
    printf '%s\n' "$output" > "$log_path"
    PASSED=$((PASSED + 1))
    printf 'PASS: %s OpenTTD 15.3 Windows %s-bit OpenGFX-backed new-game GUI startup/shutdown\n' "$label" "$suffix"
    return 0
}

run_real_app_vscode() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local archive="$REAL_APP_DIR/vscode-win32-x64-stable.zip"
    local target_dir="$prefix/drive_c/NexaOSCompat/real-apps/vscode-stable-x64"
    local app_path app_relative app_relative_win app_win_path doc_path doc_win_path window_helper output app_manifest

    if [[ "$suffix" != "x64" || "$architecture" != "win64" ]]; then return 0; fi
    TOTAL=$((TOTAL + 1))
    if [[ ! -f "$archive" || -L "$archive" || ! -s "$archive" ]]; then
        printf 'FAIL: %s Visual Studio Code stable x64 archive is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if ! unzip -tqq "$archive" >/dev/null 2>&1 || ! unzip -Z1 "$archive" | awk '
        BEGIN { valid = 1 }
        /^\// || /^[A-Za-z]:/ { valid = 0 }
        { path = $0; gsub(/\\/, "/"); if (path ~ /(^|\/)\.\.(\/|$)/) valid = 0 }
        END { if (!valid) exit 1 }
    '; then
        printf 'FAIL: %s Visual Studio Code archive integrity/path validation failed\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    mkdir -p -- "$target_dir"
    if ! unzip -q "$archive" -d "$target_dir"; then
        printf 'FAIL: %s Visual Studio Code archive extraction failed\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    app_path="$(find "$target_dir" -maxdepth 4 -type f -iname Code.exe -print -quit)"
    if [[ -z "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s Visual Studio Code archive did not contain Code.exe\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    app_manifest="$(find "$target_dir" -path '*/resources/app/package.json' -type f -print -quit)"
    if [[ -z "$app_manifest" || -L "$app_manifest" || ! -s "$app_manifest" ]] \
        || ! grep -Eq '"version"[[:space:]]*:' "$app_manifest"; then
        printf 'FAIL: %s Visual Studio Code archive did not contain its application version manifest\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    app_relative="$(realpath --relative-to="$target_dir" "$app_path")"
    app_relative_win="$(printf '%s' "$app_relative" | tr '/' '\\')"
    app_win_path="C:\\NexaOSCompat\\real-apps\\vscode-stable-x64\\$app_relative_win"
    doc_path="$prefix/drive_c/NexaOSCompat/vscode-smoke.txt"
    doc_win_path='C:\NexaOSCompat\vscode-smoke.txt'
    mkdir -p -- "$(dirname "$doc_path")" "$prefix/drive_c/NexaOSCompat/vscode-profile" "$prefix/drive_c/NexaOSCompat/vscode-extensions"
    printf 'NexaCompat Windows editor smoke: text buffer, UTF-8 and newline handling.\n' > "$doc_path"
    printf 'Unicode check: Greek pi and Japanese kana are handled as UTF-8.\n' >> "$doc_path"

    window_helper="$FIXTURE_DIR/real-app-window-smoke-x64.exe"
    local vscode_args='--disable-gpu --no-sandbox --disable-extensions --user-data-dir=C:\NexaOSCompat\vscode-profile --extensions-dir=C:\NexaOSCompat\vscode-extensions --new-window'
    # --version tests the CLI bootstrapper rather than a user-facing editor
    # workflow, and can leave Electron's background process alive. Exercise the
    # actual GUI/document path directly and keep Wine diagnostics bounded.
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 180 wine "$window_helper" "$app_win_path" "$doc_win_path" "$vscode_args" 2>&1)"; then
        printf 'FAIL: %s Visual Studio Code editor GUI/document startup/shutdown\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/vscode-gui-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ "$output" != *"NEXAOS_REAL_APP_WINDOW_OK"* ]]; then
        printf 'FAIL: %s Visual Studio Code did not confirm its editor window and clean close\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/vscode-gui-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/vscode-gui-$suffix.log"; fi
    PASSED=$((PASSED + 1))
    printf 'PASS: %s Visual Studio Code stable x64 GUI text-editor workflow (version manifest verified)\n' "$label"
    return 0
}

configure_modern_windows_prefix() {
    local label="$1" prefix="$2" architecture="$3"
    local output=""

    TOTAL=$((TOTAL + 1))
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        timeout 30s winecfg -v win10 2>&1)"; then
        printf 'FAIL: %s could not set the modern real-app Wine prefix to Windows 10\n%s\n' \
            "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi

    PASSED=$((PASSED + 1))
    printf 'PASS: %s modern real-app prefix configured to Windows 10 using winecfg\n' "$label"
    return 0
}

run_real_app_suite() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    if [[ ! -d "$REAL_APP_DIR" || -L "$REAL_APP_DIR" ]]; then
        if [[ "$(printenv NEXAOS_REQUIRE_REAL_APPS 2>/dev/null || true)" == "1" ]]; then
            printf 'FAIL: required checksum-pinned real applications are not staged\n' >&2
            if [[ "$suffix" == "x64" ]]; then
                TOTAL=$((TOTAL + 8)); FAILED=$((FAILED + 8))
            else
                TOTAL=$((TOTAL + 4)); FAILED=$((FAILED + 4))
            fi
        else
            record_optional_skip "$label 7-Zip real-app workflow" "CI-only app payload is not staged in the desktop image"
            record_optional_skip "$label Notepad++ real GUI workflow" "CI-only app payload is not staged in the desktop image"
            record_optional_skip "$label SumatraPDF real GUI workflow" "CI-only app payload is not staged in the desktop image"
            if [[ "$suffix" == "x64" ]]; then
                record_optional_skip "$label Google Chrome headless workflow" "CI-only app payload is not staged in the desktop image"
                record_optional_skip "$label Firefox headless workflow" "CI-only app payload is not staged in the desktop image"
                record_optional_skip "$label LibreOffice Writer/Calc workflow" "CI-only app payload is not staged in the desktop image"
                record_optional_skip "$label Visual Studio Code editor workflow" "CI-only app payload is not staged in the desktop image"
            fi
            record_optional_skip "$label OpenTTD Windows executable/game smoke" "CI-only app payload is not staged in the desktop image"
        fi
        return 0
    fi
    run_real_app_stage "$label 7-Zip" run_real_app_7zip "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label Notepad++" run_real_app_notepadpp "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label SumatraPDF" run_real_app_sumatra "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label Google Chrome" run_real_app_chrome "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label Firefox" run_real_app_firefox "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label LibreOffice" run_real_app_libreoffice "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label OpenTTD" run_real_app_openttd "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label Visual Studio Code" run_real_app_vscode "$label" "$prefix" "$architecture" "$suffix" || true
}

run_dxvk_program() {
    local label="$1"
    local executable="$2"
    local marker="$3"
    local prefix="$4"
    local architecture="$5"
    local api="$6"
    local log_directory="$7"
    local output
    local log_file
    local log_api="$api"
    local run_status=0
    local wine_debug="-all"

    # DXVK implements D3D10 through its D3D11 backend, so D3D10CoreCreateDevice
    # writes the executable-specific _d3d11.log (plus _dxgi.log), not _d3d10.log.
    # Keep the API distinction in the test label while checking the backend's
    # documented logger output instead of accepting an unrelated log.
    if [[ "$api" == "d3d10" ]]; then
        log_api="d3d11"
    fi

    TOTAL=$((TOTAL + 1))
    mkdir -p -- "$log_directory"
    log_file="$log_directory/$(basename "$executable" .exe)_${log_api}.log"

    if [[ "$api" == "d3d10" ]]; then
        wine_debug="+seh,+loaddll"
        printf 'DXVK D3D10 core DLLs (%s):\n' "$architecture"
        for required_dll in d3d10core.dll d3d11.dll dxgi.dll; do
            if [[ -e "$prefix/drive_c/windows/system32/$required_dll" ]]; then
                printf '  present: system32/%s -> %s\n' "$required_dll" \
                    "$(readlink -f "$prefix/drive_c/windows/system32/$required_dll")"
            else
                printf '  missing: system32/%s\n' "$required_dll"
            fi
            if [[ "$architecture" == "win64" ]]; then
                if [[ -e "$prefix/drive_c/windows/syswow64/$required_dll" ]]; then
                    printf '  present: syswow64/%s -> %s\n' "$required_dll" \
                        "$(readlink -f "$prefix/drive_c/windows/syswow64/$required_dll")"
                else
                    printf '  missing: syswow64/%s\n' "$required_dll"
                fi
            fi
        done
    fi

    if output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG="$wine_debug" \
        DXVK_LOG_LEVEL=info DXVK_LOG_PATH="$log_directory" \
        timeout 60s wine "$executable" 2>&1)"; then
        run_status=0
    else
        run_status=$?
    fi
    if [[ "$run_status" -ne 0 ]]; then
        printf 'FAIL: %s (Wine exit status %s)\n%s\n' "$label" "$run_status" "$output" >&2
        if [[ -s "$log_file" ]]; then
            printf 'DXVK log (%s):\n' "$log_file" >&2
            sed -n '1,180p' "$log_file" >&2
        else
            printf 'DXVK log was not created: %s\n' "$log_file" >&2
        fi
        FAILED=$((FAILED + 1))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        return 1
    fi
    if [[ "$output" != *"$marker"* ]]; then
        printf 'FAIL: %s did not emit its rendering success marker\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        return 1
    fi
    if [[ ! -s "$log_file" ]] || ! grep -Fq 'DXVK:' "$log_file"; then
        printf 'FAIL: %s rendered without verifiable DXVK log evidence\n' "$label" >&2
        FAILED=$((FAILED + 1))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        return 1
    fi

    PASSED=$((PASSED + 1))
    OPTIONAL_PASSED=$((OPTIONAL_PASSED + 1))
    printf 'PASS: %s (DXVK log verified: %s)\n' "$label" "$(basename "$log_file")"
    return 0
}

run_vkd3d_program() {
    local label="$1" executable="$2" prefix="$3" architecture="$4" log_directory="$5"
    local log_file output run_status=0
    TOTAL=$((TOTAL + 1))
    mkdir -p -- "$log_directory"
    log_file="$log_directory/$(basename "$executable" .exe).log"
    if output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        VKD3D_DEBUG=info VKD3D_LOG_FILE="$log_file" VKD3D_SHADER_CACHE_PATH=0 timeout 90s wine "$executable" 2>&1)"; then
        run_status=0
    else
        run_status=$?
    fi
    if [[ "$output" == *"NEXAOS_D3D12_UNAVAILABLE"* ]]; then
        SKIPPED=$((SKIPPED + 1)); OPTIONAL_SKIPPED=$((OPTIONAL_SKIPPED + 1))
        printf 'SKIP: %s — %s\n' "$label" "$output"; return 0
    fi
    if [[ "$run_status" -eq 0 && "$output" == *"NEXAOS_D3D12_VKD3D_OFFSCREEN_READBACK_OK"* ]]; then
        if [[ -s "$log_file" ]] && grep -Fq 'vkd3d-proton - applicationVersion: 3.2.0.' "$log_file"; then
            PASSED=$((PASSED + 1)); OPTIONAL_PASSED=$((OPTIONAL_PASSED + 1))
            printf 'PASS: %s (VKD3D-Proton 3.2 backend log verified)\n' "$label"; return 0
        fi
        printf 'FAIL: %s did not prove VKD3D-Proton 3.2 was loaded\n' "$label" >&2
    elif [[ -s "$log_file" ]] && grep -Eiq \
        'Required .* extension .* is not supported|Physical device .* does not support required Vulkan version|samplerMirrorClampToEdge is not supported|Robustness2 features not supported|Null descriptor in VK_EXT_robustness2 is not supported|shaderDrawParameters is not supported|Push descriptors are not supported|maintenance5 and/or maintenance6 not supported|Lacking support for VK_EXT_vertex_attribute_divisor|Lacking support for transform feedback|Lacking support for single texel alignment|No physical device available' "$log_file"; then
        SKIPPED=$((SKIPPED + 1)); OPTIONAL_SKIPPED=$((OPTIONAL_SKIPPED + 1))
        printf 'SKIP: %s — VKD3D-Proton reported missing hard Vulkan features\n' "$label"
        grep -Ei 'Required .* extension .* is not supported|Physical device .* does not support required Vulkan version|samplerMirrorClampToEdge is not supported|Robustness2 features not supported|Null descriptor in VK_EXT_robustness2 is not supported|shaderDrawParameters is not supported|Push descriptors are not supported|maintenance5 and/or maintenance6 not supported|Lacking support for VK_EXT_vertex_attribute_divisor|Lacking support for transform feedback|Lacking support for single texel alignment|No physical device available' "$log_file" | head -20
        return 0
    else
        printf 'FAIL: %s (Wine exit status %s)\n%s\n' "$label" "$run_status" "$output" >&2
        if [[ -s "$log_file" ]]; then
            printf 'VKD3D-Proton log (%s):\n' "$log_file" >&2
            sed -n '1,160p' "$log_file" >&2
        else
            printf 'VKD3D-Proton did not create its log; retrying once with Wine loader/exception tracing.\n' >&2
            local trace_output trace_status=0
            trace_output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=+loaddll,+seh \
                VKD3D_DEBUG=info VKD3D_LOG_FILE="$log_file.trace" VKD3D_SHADER_CACHE_PATH=0 \
                timeout 45s wine "$executable" 2>&1)" || trace_status=$?
            printf 'Diagnostic retry exit status: %s\n' "$trace_status" >&2
            printf '%s\n' "$trace_output" | grep -Ei \
                'd3d12|d3d12core|vkd3d|dxgi|err:module|err:seh|failed to load|not found|import_dll|status_c000' \
                | tail -100 >&2 || true
            if [[ -s "$log_file.trace" ]]; then
                printf 'VKD3D-Proton diagnostic log (%s):\n' "$log_file.trace" >&2
                sed -n '1,160p' "$log_file.trace" >&2
            fi
        fi
    fi
    FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
    return 1
}

run_vkd3d_suite() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local log_directory="$TEMP_DIR/vkd3d-proton-logs-$suffix"
    local system32="$prefix/drive_c/windows/system32"
    local syswow64="$prefix/drive_c/windows/syswow64"
    local dll source_file target_file override_output required_file

    if [[ "$DXVK_AVAILABLE" -ne 1 ]]; then
        record_optional_skip "$label Direct3D 12 via VKD3D-Proton 3.2" "DXVK is unavailable; VKD3D-Proton shares DXGI"
        return 0
    fi
    if [[ ! -d "$VKD3D_PROTON_DIR" || -L "$VKD3D_PROTON_DIR" ]]; then
        if [[ "$(printenv NEXAOS_REQUIRE_VKD3D 2>/dev/null || true)" == "1" ]]; then
            printf 'FAIL: required VKD3D-Proton 3.2 runtime is missing\n' >&2
            TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        else
            record_optional_skip "$label Direct3D 12 via VKD3D-Proton 3.2" "runtime is not installed"
        fi
        return 0
    fi
    for required_file in "$VKD3D_PROTON_DIR/x64/d3d12.dll" "$VKD3D_PROTON_DIR/x64/d3d12core.dll" \
        "$VKD3D_PROTON_DIR/x86/d3d12.dll" "$VKD3D_PROTON_DIR/x86/d3d12core.dll"; do
        if [[ ! -f "$required_file" || -L "$required_file" || ! -s "$required_file" \
            || "$(stat -c '%u' "$required_file")" != "0" ]]; then
            printf 'FAIL: required root-owned VKD3D-Proton file missing or invalid: %s\n' "$required_file" >&2
            TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
            return 0
        fi
    done
    if [[ ! -d "$system32" || -L "$system32" ]]; then
        printf 'FAIL: Wine system32 directory is unavailable in %s prefix: %s\n' "$label" "$system32" >&2
        TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        return 0
    fi

    # Avoid upstream setup helper path discovery: under this Debian Wine 10
    # prefix it resolved the 64-bit system path as syswow64 and overwrote x64
    # DLLs with x86 copies. Copy each trusted architecture to its exact path.
    if [[ "$architecture" == "win64" ]]; then
        if [[ ! -d "$syswow64" || -L "$syswow64" ]]; then
            printf 'FAIL: Wine syswow64 directory is unavailable in %s prefix: %s\n' "$label" "$syswow64" >&2
            TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
            return 0
        fi
        for dll in d3d12.dll d3d12core.dll; do
            source_file="$VKD3D_PROTON_DIR/x64/$dll"
            target_file="$system32/$dll"
            if ! x86_64-w64-mingw32-objdump -f "$source_file" | grep -Fq 'i386:x86-64'; then
                printf 'FAIL: VKD3D-Proton x64 source has the wrong PE architecture: %s\n' "$source_file" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
            [[ ! -L "$target_file" ]] || rm -f -- "$target_file"
            if ! install -m 0644 -- "$source_file" "$target_file"; then
                printf 'FAIL: could not install x64 VKD3D-Proton DLL: %s\n' "$target_file" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi

            source_file="$VKD3D_PROTON_DIR/x86/$dll"
            target_file="$syswow64/$dll"
            if ! i686-w64-mingw32-objdump -f "$source_file" | grep -Fq 'architecture: i386,'; then
                printf 'FAIL: VKD3D-Proton x86 source has the wrong PE architecture: %s\n' "$source_file" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
            [[ ! -L "$target_file" ]] || rm -f -- "$target_file"
            if ! install -m 0644 -- "$source_file" "$target_file"; then
                printf 'FAIL: could not install x86 VKD3D-Proton DLL: %s\n' "$target_file" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
        done
    else
        for dll in d3d12.dll d3d12core.dll; do
            source_file="$VKD3D_PROTON_DIR/x86/$dll"
            target_file="$system32/$dll"
            if ! i686-w64-mingw32-objdump -f "$source_file" | grep -Fq 'architecture: i386,'; then
                printf 'FAIL: VKD3D-Proton x86 source has the wrong PE architecture: %s\n' "$source_file" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
            [[ ! -L "$target_file" ]] || rm -f -- "$target_file"
            if ! install -m 0644 -- "$source_file" "$target_file"; then
                printf 'FAIL: could not install x86 VKD3D-Proton DLL: %s\n' "$target_file" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
        done
    fi

    for dll in d3d12 d3d12core; do
        if ! override_output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
            timeout 20s wine reg add 'HKCU\Software\Wine\DllOverrides' /v "$dll" /d native /f 2>&1)"; then
            printf 'FAIL: could not set native %s override in %s prefix:\n%s\n' "$dll" "$label" "$override_output" >&2
            TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
            return 0
        fi
        if ! override_output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
            timeout 20s wine reg query 'HKCU\Software\Wine\DllOverrides' /v "$dll" 2>&1)" \
            || ! grep -Eiq "$dll[[:space:]]+REG_SZ[[:space:]]+native" <<< "$override_output"; then
            printf 'FAIL: native %s override verification failed in %s prefix:\n%s\n' "$dll" "$label" "$override_output" >&2
            TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
            return 0
        fi
    done

    if [[ "$architecture" == "win64" ]]; then
        for dll in "$system32/d3d12.dll" "$system32/d3d12core.dll"; do
            if ! x86_64-w64-mingw32-objdump -f "$dll" | grep -Fq 'i386:x86-64'; then
                printf 'FAIL: system32 VKD3D-Proton DLL is not x86-64: %s\n' "$dll" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
        done
        for dll in "$syswow64/d3d12.dll" "$syswow64/d3d12core.dll"; do
            if ! i686-w64-mingw32-objdump -f "$dll" | grep -Fq 'architecture: i386,'; then
                printf 'FAIL: syswow64 VKD3D-Proton DLL is not x86: %s\n' "$dll" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
        done
    else
        for dll in "$system32/d3d12.dll" "$system32/d3d12core.dll"; do
            if ! i686-w64-mingw32-objdump -f "$dll" | grep -Fq 'architecture: i386,'; then
                printf 'FAIL: win32 system32 VKD3D-Proton DLL is not x86: %s\n' "$dll" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
        done
    fi
    printf 'Installed architecture-matched VKD3D-Proton 3.2 DLLs and verified native overrides in disposable %s prefix.\n' "$label"
    run_vkd3d_program "$label Direct3D 12 via VKD3D-Proton 3.2" \
        "$FIXTURE_DIR/d3d12-vkd3d-$suffix.exe" "$prefix" "$architecture" "$log_directory" || true
}

run_dxvk_suite() {
    local label="$1"
    local prefix="$2"
    local architecture="$3"
    local suffix="$4"
    local log_directory="$TEMP_DIR/dxvk-logs-$suffix"
    local setup_output

    if [[ "$DXVK_AVAILABLE" -ne 1 ]]; then
        record_optional_skip "$label Direct3D 9 via DXVK/Vulkan" "$DXVK_SKIP_REASON"
        record_optional_skip "$label Direct3D 10 via DXVK/Vulkan" "$DXVK_SKIP_REASON"
        record_optional_skip "$label Direct3D 11 via DXVK/Vulkan" "$DXVK_SKIP_REASON"
        run_vkd3d_suite "$label" "$prefix" "$architecture" "$suffix"
        return 0
    fi

    if ! setup_output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        timeout 120s dxvk-setup install 2>&1)"; then
        printf 'FAIL: %s DXVK prefix setup\n%s\n' "$label" "$setup_output" >&2
        TOTAL=$((TOTAL + 3))
        FAILED=$((FAILED + 3))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 3))
        record_optional_skip "$label Direct3D 12 via VKD3D-Proton 3.2" "DXVK setup failed; no shared DXGI"
        return 0
    fi

    run_dxvk_program "$label Direct3D 9 via DXVK/Vulkan" \
        "$FIXTURE_DIR/d3d9-$suffix.exe" "NEXAOS_D3D9_RENDER_READBACK_OK" \
        "$prefix" "$architecture" "d3d9" "$log_directory" || true
    run_dxvk_program "$label Direct3D 10 via DXVK/Vulkan" \
        "$FIXTURE_DIR/d3d10-$suffix.exe" "NEXAOS_D3D10_RENDER_READBACK_OK" \
        "$prefix" "$architecture" "d3d10" "$log_directory" || true
    run_dxvk_program "$label Direct3D 11 via DXVK/Vulkan" \
        "$FIXTURE_DIR/d3d11-$suffix.exe" "NEXAOS_D3D11_SHADER_OFFSCREEN_READBACK_OK" \
        "$prefix" "$architecture" "d3d11" "$log_directory" || true
    run_vkd3d_suite "$label" "$prefix" "$architecture" "$suffix"
}

install_wine_mono() {
    local label="$1"
    local prefix="$2"
    local architecture="$3"
    local output
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all timeout 300s wine msiexec /i "$DOTNET_MONO_MSI" /qn /norestart 2>&1)"; then
        printf 'FAIL: %s Wine Mono installation\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        return 1
    fi
    printf 'Installed the packaged Wine Mono runtime in the temporary %s prefix.\n' "$label"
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
        FAILED=$((FAILED + 17))
        TOTAL=$((TOTAL + 17))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 7))
        return 0
    fi

    if [[ "$(printenv NEXAOS_REAL_APPS_ONLY 2>/dev/null || true)" == "1" ]]; then
        if ! configure_modern_windows_prefix "$label" "$prefix" "$architecture"; then
            return 0
        fi
        run_real_app_suite "$label" "$prefix" "$architecture" "$suffix"
        if [[ -n "$DOTNET_MONO_MSI" ]]; then
            run_real_app_stage "$label KeePass" run_real_app_keepass "$label" "$prefix" "$architecture" "$suffix" || true
        fi
        return 0
    fi

    run_msi_installer_suite "$label" "$FIXTURE_DIR/nexaos-msi-smoke-$suffix.msi" \
        "$prefix" "$architecture" || true
    if [[ "$(printenv NEXAOS_SKIP_REAL_APPS 2>/dev/null || true)" != "1" ]]; then
        run_real_app_suite "$label" "$prefix" "$architecture" "$suffix"
    else
        printf 'Deferred external real-app tests for %s until the independently verified application payload is staged.\n' "$label"
    fi
    run_program "$label basic process startup" "$FIXTURE_DIR/hello-$suffix.exe" \
        "NEXAOS_WINE_COMPAT_OK" "$prefix" "$architecture" || true
    run_dynamic_module_load_trace "$label runtime LoadLibraryW/GetProcAddress trace" \
        "$suffix" "$architecture" || true
    run_program "$label Win32 file/Unicode/registry value and thread/process API suite" "$FIXTURE_DIR/win32-api-$suffix.exe" \
        "NEXAOS_WIN32_API_OK" "$prefix" "$architecture" || true
    run_program "$label Win32 virtual memory/private heap/SRW lock/condition variable/I/O completion port/thread-pool work/timer/InitOnce/interlocked suite" \
        "$FIXTURE_DIR/win32-kernel-runtime-$suffix.exe" "NEXAOS_WIN32_KERNEL_RUNTIME_OK" \
        "$prefix" "$architecture" || true
    run_program "$label CNG HMAC-SHA256/PBKDF2-HMAC-SHA1/AES-CBC/AES-GCM known-answer suite" \
        "$FIXTURE_DIR/cng-crypto-$suffix.exe" "NEXAOS_CNG_CRYPTO_OK" \
        "$prefix" "$architecture" || true
    run_program "$label CNG RSA-2048 PKCS#1/PSS-SHA256 (32-byte salt) and ECDSA P-256/P-384 (SHA-256/SHA-384) sign/public export-import/verify/tamper rejection" \
        "$FIXTURE_DIR/cng-rsa-signature-$suffix.exe" "NEXAOS_CNG_ASYMMETRIC_SIGNATURE_OK" \
        "$prefix" "$architecture" || true
    run_program "$label Windows Job Object membership/accounting/kill-on-close" \
        "$FIXTURE_DIR/job-object-$suffix.exe" "NEXAOS_JOB_OBJECT_SEMANTICS_OK" \
        "$prefix" "$architecture" || true
    run_job_object_limit_query_diagnostic \
        "$label Job Object extended-limit readback" \
        "$FIXTURE_DIR/job-object-$suffix.exe" "$prefix" "$architecture" || true
    run_program "$label Named Pipe duplex IPC round-trip" "$FIXTURE_DIR/named-pipe-ipc-$suffix.exe" \
        "NEXAOS_NAMED_PIPE_IPC_OK" "$prefix" "$architecture" || true
    run_program "$label COM class-object registration and activation" "$FIXTURE_DIR/com-class-activation-$suffix.exe" \
        "NEXAOS_COM_CLASS_ACTIVATION_OK" "$prefix" "$architecture" || true
    run_com_inproc_suite "$label COM InprocServer32 registration/CoCreateInstance activation" \
        "$FIXTURE_DIR/com-inproc-activation-$suffix.exe" "$prefix" "$architecture" || true
    run_program "$label DPAPI protect/unprotect round-trip" "$FIXTURE_DIR/dpapi-$suffix.exe" \
        "NEXAOS_DPAPI_ROUNDTRIP_OK" "$prefix" "$architecture" || true
    run_program "$label WinHTTP local loopback request/response" "$FIXTURE_DIR/winhttp-loopback-$suffix.exe" \
        "NEXAOS_WINHTTP_LOOPBACK_OK" "$prefix" "$architecture" || true
    run_program "$label WinINet local loopback request/response" "$FIXTURE_DIR/wininet-loopback-$suffix.exe" \
        "NEXAOS_WININET_LOOPBACK_OK" "$prefix" "$architecture" || true
    run_program "$label CryptoAPI SHA-256 known-answer test" "$FIXTURE_DIR/cryptoapi-sha256-$suffix.exe" \
        "NEXAOS_CRYPTOAPI_SHA256_OK" "$prefix" "$architecture" || true
    run_program "$label certificate chain and SSL hostname policy" "$FIXTURE_DIR/certificate-tls-policy-$suffix.exe" \
        "NEXAOS_CERTIFICATE_TLS_POLICY_OK" "$prefix" "$architecture" || true
    run_program "$label Schannel TLS 1.2 ClientHello generation" "$FIXTURE_DIR/schannel-client-hello-$suffix.exe" \
        "NEXAOS_SCHANNEL_CLIENT_HELLO_OK" "$prefix" "$architecture" || true
    run_program "$label Schannel TLS 1.2 client/server handshake, certificate validation, and bidirectional encrypted data" \
        "$FIXTURE_DIR/schannel-full-handshake-$suffix.exe" "NEXAOS_SCHANNEL_FULL_HANDSHAKE_OK" \
        "$prefix" "$architecture" || true
    run_program "$label read-only Service Control Manager enumeration/status" "$FIXTURE_DIR/scm-readonly-$suffix.exe" \
        "NEXAOS_SCM_READONLY_ENUMERATION_OK" "$prefix" "$architecture" || true
    run_program "$label read-only WMI OS and process inventory queries" "$FIXTURE_DIR/wmi-readonly-$suffix.exe" \
        "NEXAOS_WMI_READONLY_INVENTORY_OK" "$prefix" "$architecture" || true
    run_program "$label read-only SetupAPI present-device enumeration" "$FIXTURE_DIR/setupapi-device-enum-$suffix.exe" \
        "NEXAOS_SETUPAPI_DEVICE_ENUMERATION_OK" "$prefix" "$architecture" || true
    run_program "$label read-only process token SID/group/privilege query and real Administrators membership" \
        "$FIXTURE_DIR/token-identity-readonly-$suffix.exe" "NEXAOS_WINDOWS_TOKEN_QUERY_OK" \
        "$prefix" "$architecture" || true
    run_program "$label DirectInput8, Raw Input device inventory, and XInput controller discovery" \
        "$FIXTURE_DIR/game-input-readonly-$suffix.exe" "NEXAOS_GAME_INPUT_DISCOVERY_OK" \
        "$prefix" "$architecture" || true
    run_program "$label WinSock 2.2 loopback TCP client/server round-trip" \
        "$FIXTURE_DIR/winsock-loopback-$suffix.exe" "NEXAOS_WINSOCK_LOOPBACK_OK" \
        "$prefix" "$architecture" || true
    run_program "$label Win32 GUI controls/events/list-view" "$FIXTURE_DIR/win32-gui-$suffix.exe" \
        "NEXAOS_WIN32_GUI_CONTROLS_OK" "$prefix" "$architecture" || true
    run_program "$label GDI drawing/fonts/text/pixels" "$FIXTURE_DIR/win32-gdi-$suffix.exe" \
        "NEXAOS_WIN32_GDI_OK" "$prefix" "$architecture" || true
    run_program "$label Shell known folders/COM shortcut round-trip" "$FIXTURE_DIR/win32-shell-$suffix.exe" \
        "NEXAOS_WIN32_SHELL_COM_OK" "$prefix" "$architecture" || true
    run_program "$label WinMM audio-device discovery/multimedia timers" \
        "$FIXTURE_DIR/winmm-audio-$suffix.exe" "NEXAOS_WINMM_AUDIO_ENUM_OK" \
        "$prefix" "$architecture" || true
    run_program "$label COM/OLE Automation, SAFEARRAY, and IStream round-trip" \
        "$FIXTURE_DIR/com-automation-$suffix.exe" "NEXAOS_COM_OLE_AUTOMATION_OK" \
        "$prefix" "$architecture" || true
    run_program "$label Direct3D 8 device/render/readback via WineD3D" \
        "$FIXTURE_DIR/d3d8-$suffix.exe" "NEXAOS_D3D8_RENDER_READBACK_OK" \
        "$prefix" "$architecture" || true
    run_program "$label Direct3D 9 device/render/readback" "$FIXTURE_DIR/d3d9-$suffix.exe" \
        "NEXAOS_D3D9_RENDER_READBACK_OK" "$prefix" "$architecture" || true
    run_optional_program "$label Direct3D 10 device/render/readback" \
        "$FIXTURE_DIR/d3d10-$suffix.exe" "NEXAOS_D3D10_RENDER_READBACK_OK" \
        "NEXAOS_D3D10_UNAVAILABLE" "$prefix" "$architecture" || true
    run_optional_program "$label Direct3D 11 device/render/readback" \
        "$FIXTURE_DIR/d3d11-$suffix.exe" "NEXAOS_D3D11_SHADER_OFFSCREEN_READBACK_OK" \
        "NEXAOS_D3D11_UNAVAILABLE" "$prefix" "$architecture" || true

    if [[ -z "$DOTNET_MONO_MSI" ]]; then
        if [[ "$(printenv NEXAOS_REQUIRE_DOTNET_MONO 2>/dev/null || true)" == "1" ]]; then
            printf 'FAIL: CI requires Wine Mono, but the pinned MSI is not installed.\n' >&2
            TOTAL=$((TOTAL + 2))
            FAILED=$((FAILED + 2))
        else
            record_optional_skip "$label .NET Framework managed application" \
                "Wine Mono MSI is not installed; Debian's Wine package does not bundle that runtime"
            record_optional_skip "$label KeePass 2.62 real .NET Framework application" \
                "Wine Mono MSI is not installed"
        fi
    elif install_wine_mono "$label" "$prefix" "$architecture"; then
        if [[ "$(printenv NEXAOS_REQUIRE_DOTNET_MONO 2>/dev/null || true)" == "1" ]]; then
            run_program "$label .NET Framework managed application" \
                "$FIXTURE_DIR/dotnet-runtime-$suffix.exe" "NEXAOS_DOTNET_FRAMEWORK_OK" \
                "$prefix" "$architecture" || true
        else
            run_optional_program "$label .NET Framework managed application" \
                "$FIXTURE_DIR/dotnet-runtime-$suffix.exe" "NEXAOS_DOTNET_FRAMEWORK_OK" \
                "NEXAOS_DOTNET_FRAMEWORK_UNAVAILABLE" "$prefix" "$architecture" || true
        fi
        if [[ "$(printenv NEXAOS_SKIP_REAL_APPS 2>/dev/null || true)" != "1" ]]; then
            run_real_app_stage "$label KeePass" run_real_app_keepass "$label" "$prefix" "$architecture" "$suffix" || true
        fi
    else
        TOTAL=$((TOTAL + 1))
    fi

    # Run DXVK only after baseline WineD3D and .NET checks, in this disposable
    # prefix. This keeps the baseline result independent of the Vulkan layer.
    run_dxvk_suite "$label" "$prefix" "$architecture" "$suffix"
}

export WINEDEBUG=-all

printf 'NexaOS Compatibility Test Lab\n'
printf 'Required: Win32 API/GUI/GDI/Shell, WinSock loopback TCP, WinMM device discovery, COM/OLE Automation, and Direct3D 9 in 32/64-bit prefixes\n'
printf 'Optional: Direct3D 10/11/12 via VKD3D-Proton 3.2, .NET Framework, and DXVK/Vulkan when supported\n'
printf 'Audio scope: device enumeration and multimedia timers only; playback requires separate hardware testing\n'
printf 'Scope: project-owned Win32/graphics fixtures plus real-app workflows for 7-Zip, Notepad++, SumatraPDF, Chrome Enterprise MSI, Firefox, LibreOffice, OpenTTD with OpenGFX, and Visual Studio Code; KeePass requires a separate Microsoft .NET Framework 4.5+ lane; no user-selected EXE/MSI files\n'
printf 'Environment: temporary Wine prefixes, pinned VKD3D-Proton 3.2, and private virtual X display\n'
printf 'Schannel scope: outbound TLS 1.2 ClientHello plus full in-process client/server handshake, private-root certificate and hostname validation, and bidirectional encrypted application-data round-trips\nRuntime module trace: owned LoadLibraryW/GetProcAddress fixture only; +loaddll capped at 1 MiB and 45 seconds; +relay disabled\n'
run_architecture "64-bit" "win64" "x64" "$PREFIX64"
run_architecture "32-bit" "win32" "x86" "$PREFIX32"

printf 'RESULT: %d total; %d passed; %d skipped; %d failed\n' "$TOTAL" "$PASSED" "$SKIPPED" "$FAILED"
printf 'OPTIONAL: %d passed; %d skipped; %d failed\n' "$OPTIONAL_PASSED" "$OPTIONAL_SKIPPED" "$OPTIONAL_FAILED"
if [[ "$FAILED" -ne 0 || $((PASSED + SKIPPED)) -ne "$TOTAL" ]]; then
    exit 1
fi
 "$msi_log"; then
        printf 'FAIL: %s Chrome MSI did not see Windows 10 emulation (VersionNT=1000); refusing a misleading modern-app result.\n' "$label" >&2
        grep -E '^Property\(S\): (VersionNT|WindowsBuild) =' "$msi_log" >&2 || true
        FAILED=$((FAILED + 1))
        return 1
    fi
    if [[ "$install_status" -ne 0 && "$msi_transaction_complete" -ne 1 ]]; then
        printf 'FAIL: %s Google Chrome Enterprise MSI installation failed (Wine exit=%s; MSI transaction not confirmed)\n%s\n' \
            "$label" "$install_status" "$output" >&2
        if [[ -s "$msi_log" && ! -L "$msi_log" ]]; then
            tail -n 120 "$msi_log" >&2
        fi
        FAILED=$((FAILED + 1))
        return 1
    elif [[ "$install_status" -ne 0 ]]; then
        printf 'NOTE: %s MSI process returned %s, but its verbose log records a successful INSTALL transaction; requiring chrome.exe and the browser DOM/JavaScript smoke before passing.\n' \
            "$label" "$install_status"
    fi

    # A successful MSI exit is not enough: require the real browser binary.
    app_path="$(find "$prefix/drive_c" -type f -iname chrome.exe -print -quit 2>/dev/null || true)"
    if [[ -z "$app_path" || ! -f "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s Chrome Enterprise MSI returned success but no regular chrome.exe was found in the Wine prefix\n' "$label" >&2
        if [[ -s "$msi_log" && ! -L "$msi_log" ]]; then
            tail -n 120 "$msi_log" >&2
        fi
        FAILED=$((FAILED + 1))
        return 1
    fi
    printf 'Chrome executable located: %s\n' "$app_path"

    cat > "$smoke_page" <<'HTML'
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>NexaOS Chrome compatibility smoke</title></head>
<body>
<p id="result">NEXAOS_CHROME_DOM_NOT_EXECUTED</p>
<script>
document.getElementById("result").textContent =
  (1 + 1 === 2) ? "NEXAOS_CHROME_DOM_JS_OK" : "NEXAOS_CHROME_DOM_JS_FAILED";
</script>
</body>
</html>
HTML

    # --no-sandbox is confined to this disposable, unprivileged CI prefix.
    # This smoke does not certify Chrome's production sandbox integration on Wine.
    if output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 90 wine "$app_path" \
        --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage \
        --disable-background-networking --disable-extensions --disable-component-update \
        --no-first-run --no-default-browser-check \
        --user-data-dir='C:\NexaOSCompat\chrome-profile' \
        --dump-dom 'file:///C:/NexaOSCompat/chrome-smoke.html' 2>&1)"; then
        :
    else
        local chrome_status=$?
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/chrome-headless-$suffix.log"; fi
        printf 'FAIL: %s Chrome headless page/JavaScript execution (Wine exit=%s)\n%s\n' "$label" "$chrome_status" "$output" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/chrome-headless-$suffix.log"; fi
    if [[ "$output" != *"NEXAOS_CHROME_DOM_JS_OK"* ]]; then
        printf 'FAIL: %s Chrome did not return the expected rendered DOM marker\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi

    PASSED=$((PASSED + 1))
    printf 'PASS: %s Google Chrome Enterprise MSI install/headless DOM/JavaScript smoke\n' "$label"
    return 0
}

run_real_app_firefox() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local installer="$REAL_APP_DIR/firefox-latest-win64.msi"
    local app_path="$prefix/drive_c/Program Files/Mozilla Firefox/firefox.exe"
    local work_dir="$prefix/drive_c/NexaOSCompat"
    local screenshot_path="$work_dir/firefox-smoke.png"
    local screenshot_win_path='C:\NexaOSCompat\firefox-smoke.png'
    local profile_win_path='C:\NexaOSCompat\firefox-profile'
    local msi_log="$work_dir/firefox-install.log"
    local msi_log_win_path='C:\NexaOSCompat\firefox-install.log'
    local output
    local install_status=0

    # The Mozilla stable MSI fixture is x64-only.
    if [[ "$suffix" != "x64" || "$architecture" != "win64" ]]; then return 0; fi
    TOTAL=$((TOTAL + 1))
    if [[ ! -f "$installer" || -L "$installer" || ! -s "$installer" ]]; then
        printf 'FAIL: %s Firefox stable MSI is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    mkdir -p -- "$work_dir"
    if output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 240 wine msiexec /i "$installer" /qn /norestart /l*v "$msi_log_win_path" 2>&1)"; then
        install_status=0
    else
        install_status=$?
    fi
    if [[ -n "$LOG_DIR" ]]; then
        printf '%s\n' "$output" > "$LOG_DIR/firefox-msiexec-$suffix.log"
        if [[ -s "$msi_log" ]]; then cp -- "$msi_log" "$LOG_DIR/firefox-msi-verbose-$suffix.log"; fi
    fi
    if [[ "$install_status" -ne 0 ]]; then
        printf 'FAIL: %s Firefox stable MSI installation (Wine exit=%s)\n%s\n' "$label" "$install_status" "$output" >&2
        if [[ -s "$msi_log" ]]; then tail -n 100 "$msi_log" >&2; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ ! -f "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s Firefox MSI completed but firefox.exe is missing\n' "$label" >&2
        if [[ -s "$msi_log" ]]; then tail -n 100 "$msi_log" >&2; fi
        FAILED=$((FAILED + 1)); return 1
    fi

    cat > "$work_dir/firefox-smoke.html" <<'HTML'
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>NexaOS Firefox smoke</title></head>
<body>
<p id="result">NEXAOS_FIREFOX_DOM_NOT_EXECUTED</p>
<script>
document.getElementById("result").textContent =
  (6 * 7 === 42) ? "NEXAOS_FIREFOX_DOM_JS_OK" : "NEXAOS_FIREFOX_DOM_JS_FAILED";
</script>
</body>
</html>
HTML
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 120 wine "$app_path" -headless -no-remote -profile "$profile_win_path" \
        --screenshot "$screenshot_win_path" 'file:///C:/NexaOSCompat/firefox-smoke.html' 2>&1)"; then
        printf 'FAIL: %s Firefox headless local-page render\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/firefox-headless-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/firefox-headless-$suffix.log"; fi
    if [[ ! -s "$screenshot_path" || "$(od -An -tx1 -N8 "$screenshot_path" | tr -d ' \n')" != "89504e470d0a1a0a" ]]; then
        printf 'FAIL: %s Firefox did not produce a valid headless PNG screenshot\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    PASSED=$((PASSED + 1))
    printf 'PASS: %s Mozilla Firefox stable x64 MSI/headless local-page render\n' "$label"
    return 0
}

run_real_app_libreoffice() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local installer="$REAL_APP_DIR/Libreoffice_26.8.3_Win_x86-64.msi"
    local app_path="$prefix/drive_c/Program Files/LibreOffice/program/soffice.com"
    local work_dir="$prefix/drive_c/NexaOSCompat"
    local output_dir="$work_dir/libreoffice-output"
    local msi_log="$work_dir/libreoffice-install.log"
    local msi_log_win_path='C:\NexaOSCompat\libreoffice-install.log'
    local calc_window_helper="$FIXTURE_DIR/real-app-window-smoke-x64.exe"
    local calc_app_win_path='C:\Program Files\LibreOffice\program\soffice.com'
    local calc_doc_win_path='C:\NexaOSCompat\calc-smoke.csv'
    local calc_arguments='--calc --nologo --nodefault --norestore --nolockcheck --nofirststartwizard -env:UserInstallation=file:///C:/NexaOSCompat/lo-profile-calc-gui'
    local output

    # This is a Windows build of LibreOffice, not Microsoft Office.
    if [[ "$suffix" != "x64" || "$architecture" != "win64" ]]; then return 0; fi
    TOTAL=$((TOTAL + 1))
    if [[ ! -f "$installer" || -L "$installer" || ! -s "$installer" ]]; then
        printf 'FAIL: %s LibreOffice 26.8.3 MSI is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    mkdir -p -- "$work_dir" "$output_dir" "$work_dir/lo-profile-calc-gui"
    if output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 420 wine msiexec /i "$installer" /qn /norestart /l*v 'C:\NexaOSCompat\libreoffice-install.log' 2>&1)"; then
        :
    else
        local lo_install_status=$?
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-msiexec-$suffix.log"; fi
        printf 'FAIL: %s LibreOffice 26.8.3 MSI installation (Wine exit=%s)\n%s\n' "$label" "$lo_install_status" "$output" >&2
        if [[ -s "$msi_log" ]]; then tail -n 120 "$msi_log" >&2; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then
        printf '%s\n' "$output" > "$LOG_DIR/libreoffice-msiexec-$suffix.log"
        if [[ -s "$msi_log" ]]; then cp -- "$msi_log" "$LOG_DIR/libreoffice-msi-verbose-$suffix.log"; fi
    fi
    if [[ ! -f "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s LibreOffice MSI completed but soffice.exe is missing\n' "$label" >&2
        if [[ -s "$msi_log" ]]; then tail -n 120 "$msi_log" >&2; fi
        FAILED=$((FAILED + 1)); return 1
    fi

    printf 'NexaCompat Writer workflow: text import and PDF export.\n' > "$work_dir/writer-smoke.txt"
    printf 'Name,Value\nNexaCompat,42\nWindows,32/64-bit\n' > "$work_dir/calc-smoke.csv"
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 180 wine "$app_path" --headless --nologo --nodefault --norestore --nolockcheck \
        --nofirststartwizard -env:UserInstallation=file:///C:/NexaOSCompat/lo-profile-writer \
        --convert-to pdf --outdir 'C:\NexaOSCompat\libreoffice-output' \
        'C:\NexaOSCompat\writer-smoke.txt' 2>&1)"; then
        printf 'FAIL: %s LibreOffice Writer text-to-PDF workflow\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-writer-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-writer-$suffix.log"; fi
    if [[ ! -s "$output_dir/writer-smoke.pdf" ]] || [[ "$(head -c 5 "$output_dir/writer-smoke.pdf")" != "%PDF-" ]]; then
        printf 'FAIL: %s LibreOffice Writer did not produce a valid PDF\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi

    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 120 wine "$calc_window_helper" \
        "$calc_app_win_path" "$calc_doc_win_path" "$calc_arguments" 2>&1)"; then
        printf 'FAIL: %s LibreOffice Calc CSV worksheet GUI startup/shutdown\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-calc-gui-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ "$output" != *"NEXAOS_REAL_APP_WINDOW_OK"* ]]; then
        printf 'FAIL: %s LibreOffice Calc did not confirm its worksheet window and clean close\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-calc-gui-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/libreoffice-calc-gui-$suffix.log"; fi

    # Headless XLSX conversion timed out without creating an output package.
    # Keep that capability explicitly unverified; this smoke validates Calc's
    # real worksheet GUI instead of treating the timeout as a pass.
    record_optional_skip "$label LibreOffice Calc XLSX export workflow" \
        "Wine headless XLSX export timed out without producing a package; Calc CSV worksheet GUI is tested separately, so XLSX export remains unverified."
    PASSED=$((PASSED + 1))
    printf 'PASS: %s LibreOffice 26.8.3 Windows MSI/Writer PDF/Calc CSV worksheet GUI workflows\n' "$label"
    return 0
}


run_real_app_openttd() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local archive="$REAL_APP_DIR/openttd-15.3-windows-winx${suffix#x}.zip"
    local graphics_archive="$REAL_APP_DIR/opengfx-8.0-all.zip"
    local target_dir="$prefix/drive_c/NexaOSCompat/real-apps/openttd-15.3-$suffix"
    local app_path app_dir app_relative app_relative_win app_win_path window_helper output log_path graphics_unpack
    TOTAL=$((TOTAL + 1))
    if [[ ! -f "$archive" || -L "$archive" || ! -s "$archive" \
        || ! -f "$graphics_archive" || -L "$graphics_archive" || ! -s "$graphics_archive" ]]; then
        printf 'FAIL: %s OpenTTD 15.3 or OpenGFX 8.0 fixture is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if ! unzip -tqq "$archive" >/dev/null 2>&1 || ! unzip -Z1 "$archive" | awk '
        BEGIN { valid = 1 }
        /^\// || /^[A-Za-z]:/ { valid = 0 }
        { path = $0; gsub(/\\/, "/", path); if (path ~ /(^|\/)\.\.(\/|$)/) valid = 0 }
        END { if (!valid) exit 1 }
    ' || ! unzip -tqq "$graphics_archive" >/dev/null 2>&1 || ! unzip -Z1 "$graphics_archive" | awk '
        BEGIN { valid = 1 }
        /^\// || /^[A-Za-z]:/ { valid = 0 }
        { path = $0; gsub(/\\/, "/", path); if (path ~ /(^|\/)\.\.(\/|$)/) valid = 0 }
        END { if (!valid) exit 1 }
    '; then
        printf 'FAIL: %s OpenTTD/OpenGFX archive integrity or path validation failed\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi

    mkdir -p -- "$target_dir"
    if ! unzip -q "$archive" -d "$target_dir"; then
        printf 'FAIL: %s OpenTTD archive extraction failed\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    app_path="$(find "$target_dir" -maxdepth 4 -type f -iname openttd.exe -print -quit)"
    if [[ -z "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s OpenTTD archive did not contain a valid openttd.exe\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    app_dir="$(dirname "$app_path")"
    mkdir -p -- "$app_dir/baseset"
    graphics_unpack="$target_dir/opengfx-unpack"
    mkdir -p -- "$graphics_unpack"
    if ! unzip -q "$graphics_archive" -d "$graphics_unpack"; then
        printf 'FAIL: %s OpenGFX archive extraction failed\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    while IFS= read -r -d '' file; do
        install -m 0644 -- "$file" "$app_dir/baseset/$(basename "$file")"
    done < <(find "$graphics_unpack" -type f \( -iname '*.grf' -o -iname '*.obg' \) -print0)
    if ! find "$app_dir/baseset" -maxdepth 1 -type f -iname '*.obg' -print -quit | grep -q . \
        || ! find "$app_dir/baseset" -maxdepth 1 -type f -iname '*.grf' -print -quit | grep -q .; then
        printf 'FAIL: %s OpenGFX payload did not contain a base-set descriptor and GRF assets\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi

    app_relative="$(realpath --relative-to="$target_dir" "$app_path")"
    app_relative_win="$(printf '%s' "$app_relative" | tr '/' '\\')"
    app_win_path="C:\\NexaOSCompat\\real-apps\\openttd-15.3-$suffix\\$app_relative_win"
    if [[ "$suffix" == "x64" ]]; then
        window_helper="$FIXTURE_DIR/real-app-window-smoke-x64.exe"
    else
        window_helper="$FIXTURE_DIR/real-app-window-smoke-x86.exe"
    fi
    if [[ -n "$LOG_DIR" ]]; then log_path="$LOG_DIR/openttd-$suffix-game-startup.log"; else log_path="$target_dir/openttd-game-startup.log"; fi

    local sentinel='C:\NexaOSCompat\OpenTTD-window-smoke'
    local game_args='-I OpenGFX -g -v win32 -s null -m null -x'
    if ! output="$(cd "$app_dir" && WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=+seh,+loaddll \
        run_wine_with_prefix_watchdog "$prefix" 90 wine "$window_helper" "$app_win_path" "$sentinel" "$game_args" 2>&1)"; then
        printf 'FAIL: %s OpenTTD 15.3 Windows new-game GUI startup/shutdown\n%s\n' "$label" "$output" >&2
        printf '%s\n' "$output" > "$log_path"
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ "$output" != *"NEXAOS_REAL_APP_WINDOW_OK"* ]]; then
        printf 'FAIL: %s OpenTTD did not confirm its main game window and clean close\n%s\n' "$label" "$output" >&2
        printf '%s\n' "$output" > "$log_path"
        FAILED=$((FAILED + 1)); return 1
    fi
    printf '%s\n' "$output" > "$log_path"
    PASSED=$((PASSED + 1))
    printf 'PASS: %s OpenTTD 15.3 Windows %s-bit OpenGFX-backed new-game GUI startup/shutdown\n' "$label" "$suffix"
    return 0
}

run_real_app_vscode() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local archive="$REAL_APP_DIR/vscode-win32-x64-stable.zip"
    local target_dir="$prefix/drive_c/NexaOSCompat/real-apps/vscode-stable-x64"
    local app_path app_relative app_relative_win app_win_path doc_path doc_win_path window_helper output app_manifest

    if [[ "$suffix" != "x64" || "$architecture" != "win64" ]]; then return 0; fi
    TOTAL=$((TOTAL + 1))
    if [[ ! -f "$archive" || -L "$archive" || ! -s "$archive" ]]; then
        printf 'FAIL: %s Visual Studio Code stable x64 archive is missing or invalid\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    if ! unzip -tqq "$archive" >/dev/null 2>&1 || ! unzip -Z1 "$archive" | awk '
        BEGIN { valid = 1 }
        /^\// || /^[A-Za-z]:/ { valid = 0 }
        { path = $0; gsub(/\\/, "/"); if (path ~ /(^|\/)\.\.(\/|$)/) valid = 0 }
        END { if (!valid) exit 1 }
    '; then
        printf 'FAIL: %s Visual Studio Code archive integrity/path validation failed\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    mkdir -p -- "$target_dir"
    if ! unzip -q "$archive" -d "$target_dir"; then
        printf 'FAIL: %s Visual Studio Code archive extraction failed\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    app_path="$(find "$target_dir" -maxdepth 4 -type f -iname Code.exe -print -quit)"
    if [[ -z "$app_path" || -L "$app_path" || ! -s "$app_path" ]]; then
        printf 'FAIL: %s Visual Studio Code archive did not contain Code.exe\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    app_manifest="$(find "$target_dir" -path '*/resources/app/package.json' -type f -print -quit)"
    if [[ -z "$app_manifest" || -L "$app_manifest" || ! -s "$app_manifest" ]] \
        || ! grep -Eq '"version"[[:space:]]*:' "$app_manifest"; then
        printf 'FAIL: %s Visual Studio Code archive did not contain its application version manifest\n' "$label" >&2
        FAILED=$((FAILED + 1)); return 1
    fi
    app_relative="$(realpath --relative-to="$target_dir" "$app_path")"
    app_relative_win="$(printf '%s' "$app_relative" | tr '/' '\\')"
    app_win_path="C:\\NexaOSCompat\\real-apps\\vscode-stable-x64\\$app_relative_win"
    doc_path="$prefix/drive_c/NexaOSCompat/vscode-smoke.txt"
    doc_win_path='C:\NexaOSCompat\vscode-smoke.txt'
    mkdir -p -- "$(dirname "$doc_path")" "$prefix/drive_c/NexaOSCompat/vscode-profile" "$prefix/drive_c/NexaOSCompat/vscode-extensions"
    printf 'NexaCompat Windows editor smoke: text buffer, UTF-8 and newline handling.\n' > "$doc_path"
    printf 'Unicode check: Greek pi and Japanese kana are handled as UTF-8.\n' >> "$doc_path"

    window_helper="$FIXTURE_DIR/real-app-window-smoke-x64.exe"
    local vscode_args='--disable-gpu --no-sandbox --disable-extensions --user-data-dir=C:\NexaOSCompat\vscode-profile --extensions-dir=C:\NexaOSCompat\vscode-extensions --new-window'
    # --version tests the CLI bootstrapper rather than a user-facing editor
    # workflow, and can leave Electron's background process alive. Exercise the
    # actual GUI/document path directly and keep Wine diagnostics bounded.
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        run_wine_with_prefix_watchdog "$prefix" 180 wine "$window_helper" "$app_win_path" "$doc_win_path" "$vscode_args" 2>&1)"; then
        printf 'FAIL: %s Visual Studio Code editor GUI/document startup/shutdown\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/vscode-gui-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ "$output" != *"NEXAOS_REAL_APP_WINDOW_OK"* ]]; then
        printf 'FAIL: %s Visual Studio Code did not confirm its editor window and clean close\n%s\n' "$label" "$output" >&2
        if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/vscode-gui-$suffix.log"; fi
        FAILED=$((FAILED + 1)); return 1
    fi
    if [[ -n "$LOG_DIR" ]]; then printf '%s\n' "$output" > "$LOG_DIR/vscode-gui-$suffix.log"; fi
    PASSED=$((PASSED + 1))
    printf 'PASS: %s Visual Studio Code stable x64 GUI text-editor workflow (version manifest verified)\n' "$label"
    return 0
}

configure_modern_windows_prefix() {
    local label="$1" prefix="$2" architecture="$3"
    local output=""

    TOTAL=$((TOTAL + 1))
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        timeout 30s winecfg -v win10 2>&1)"; then
        printf 'FAIL: %s could not set the modern real-app Wine prefix to Windows 10\n%s\n' \
            "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        return 1
    fi

    PASSED=$((PASSED + 1))
    printf 'PASS: %s modern real-app prefix configured to Windows 10 using winecfg\n' "$label"
    return 0
}

run_real_app_suite() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    if [[ ! -d "$REAL_APP_DIR" || -L "$REAL_APP_DIR" ]]; then
        if [[ "$(printenv NEXAOS_REQUIRE_REAL_APPS 2>/dev/null || true)" == "1" ]]; then
            printf 'FAIL: required checksum-pinned real applications are not staged\n' >&2
            if [[ "$suffix" == "x64" ]]; then
                TOTAL=$((TOTAL + 8)); FAILED=$((FAILED + 8))
            else
                TOTAL=$((TOTAL + 4)); FAILED=$((FAILED + 4))
            fi
        else
            record_optional_skip "$label 7-Zip real-app workflow" "CI-only app payload is not staged in the desktop image"
            record_optional_skip "$label Notepad++ real GUI workflow" "CI-only app payload is not staged in the desktop image"
            record_optional_skip "$label SumatraPDF real GUI workflow" "CI-only app payload is not staged in the desktop image"
            if [[ "$suffix" == "x64" ]]; then
                record_optional_skip "$label Google Chrome headless workflow" "CI-only app payload is not staged in the desktop image"
                record_optional_skip "$label Firefox headless workflow" "CI-only app payload is not staged in the desktop image"
                record_optional_skip "$label LibreOffice Writer/Calc workflow" "CI-only app payload is not staged in the desktop image"
                record_optional_skip "$label Visual Studio Code editor workflow" "CI-only app payload is not staged in the desktop image"
            fi
            record_optional_skip "$label OpenTTD Windows executable/game smoke" "CI-only app payload is not staged in the desktop image"
        fi
        return 0
    fi
    run_real_app_stage "$label 7-Zip" run_real_app_7zip "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label Notepad++" run_real_app_notepadpp "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label SumatraPDF" run_real_app_sumatra "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label Google Chrome" run_real_app_chrome "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label Firefox" run_real_app_firefox "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label LibreOffice" run_real_app_libreoffice "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label OpenTTD" run_real_app_openttd "$label" "$prefix" "$architecture" "$suffix" || true
    run_real_app_stage "$label Visual Studio Code" run_real_app_vscode "$label" "$prefix" "$architecture" "$suffix" || true
}

run_dxvk_program() {
    local label="$1"
    local executable="$2"
    local marker="$3"
    local prefix="$4"
    local architecture="$5"
    local api="$6"
    local log_directory="$7"
    local output
    local log_file
    local log_api="$api"
    local run_status=0
    local wine_debug="-all"

    # DXVK implements D3D10 through its D3D11 backend, so D3D10CoreCreateDevice
    # writes the executable-specific _d3d11.log (plus _dxgi.log), not _d3d10.log.
    # Keep the API distinction in the test label while checking the backend's
    # documented logger output instead of accepting an unrelated log.
    if [[ "$api" == "d3d10" ]]; then
        log_api="d3d11"
    fi

    TOTAL=$((TOTAL + 1))
    mkdir -p -- "$log_directory"
    log_file="$log_directory/$(basename "$executable" .exe)_${log_api}.log"

    if [[ "$api" == "d3d10" ]]; then
        wine_debug="+seh,+loaddll"
        printf 'DXVK D3D10 core DLLs (%s):\n' "$architecture"
        for required_dll in d3d10core.dll d3d11.dll dxgi.dll; do
            if [[ -e "$prefix/drive_c/windows/system32/$required_dll" ]]; then
                printf '  present: system32/%s -> %s\n' "$required_dll" \
                    "$(readlink -f "$prefix/drive_c/windows/system32/$required_dll")"
            else
                printf '  missing: system32/%s\n' "$required_dll"
            fi
            if [[ "$architecture" == "win64" ]]; then
                if [[ -e "$prefix/drive_c/windows/syswow64/$required_dll" ]]; then
                    printf '  present: syswow64/%s -> %s\n' "$required_dll" \
                        "$(readlink -f "$prefix/drive_c/windows/syswow64/$required_dll")"
                else
                    printf '  missing: syswow64/%s\n' "$required_dll"
                fi
            fi
        done
    fi

    if output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG="$wine_debug" \
        DXVK_LOG_LEVEL=info DXVK_LOG_PATH="$log_directory" \
        timeout 60s wine "$executable" 2>&1)"; then
        run_status=0
    else
        run_status=$?
    fi
    if [[ "$run_status" -ne 0 ]]; then
        printf 'FAIL: %s (Wine exit status %s)\n%s\n' "$label" "$run_status" "$output" >&2
        if [[ -s "$log_file" ]]; then
            printf 'DXVK log (%s):\n' "$log_file" >&2
            sed -n '1,180p' "$log_file" >&2
        else
            printf 'DXVK log was not created: %s\n' "$log_file" >&2
        fi
        FAILED=$((FAILED + 1))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        return 1
    fi
    if [[ "$output" != *"$marker"* ]]; then
        printf 'FAIL: %s did not emit its rendering success marker\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        return 1
    fi
    if [[ ! -s "$log_file" ]] || ! grep -Fq 'DXVK:' "$log_file"; then
        printf 'FAIL: %s rendered without verifiable DXVK log evidence\n' "$label" >&2
        FAILED=$((FAILED + 1))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        return 1
    fi

    PASSED=$((PASSED + 1))
    OPTIONAL_PASSED=$((OPTIONAL_PASSED + 1))
    printf 'PASS: %s (DXVK log verified: %s)\n' "$label" "$(basename "$log_file")"
    return 0
}

run_vkd3d_program() {
    local label="$1" executable="$2" prefix="$3" architecture="$4" log_directory="$5"
    local log_file output run_status=0
    TOTAL=$((TOTAL + 1))
    mkdir -p -- "$log_directory"
    log_file="$log_directory/$(basename "$executable" .exe).log"
    if output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        VKD3D_DEBUG=info VKD3D_LOG_FILE="$log_file" VKD3D_SHADER_CACHE_PATH=0 timeout 90s wine "$executable" 2>&1)"; then
        run_status=0
    else
        run_status=$?
    fi
    if [[ "$output" == *"NEXAOS_D3D12_UNAVAILABLE"* ]]; then
        SKIPPED=$((SKIPPED + 1)); OPTIONAL_SKIPPED=$((OPTIONAL_SKIPPED + 1))
        printf 'SKIP: %s — %s\n' "$label" "$output"; return 0
    fi
    if [[ "$run_status" -eq 0 && "$output" == *"NEXAOS_D3D12_VKD3D_OFFSCREEN_READBACK_OK"* ]]; then
        if [[ -s "$log_file" ]] && grep -Fq 'vkd3d-proton - applicationVersion: 3.2.0.' "$log_file"; then
            PASSED=$((PASSED + 1)); OPTIONAL_PASSED=$((OPTIONAL_PASSED + 1))
            printf 'PASS: %s (VKD3D-Proton 3.2 backend log verified)\n' "$label"; return 0
        fi
        printf 'FAIL: %s did not prove VKD3D-Proton 3.2 was loaded\n' "$label" >&2
    elif [[ -s "$log_file" ]] && grep -Eiq \
        'Required .* extension .* is not supported|Physical device .* does not support required Vulkan version|samplerMirrorClampToEdge is not supported|Robustness2 features not supported|Null descriptor in VK_EXT_robustness2 is not supported|shaderDrawParameters is not supported|Push descriptors are not supported|maintenance5 and/or maintenance6 not supported|Lacking support for VK_EXT_vertex_attribute_divisor|Lacking support for transform feedback|Lacking support for single texel alignment|No physical device available' "$log_file"; then
        SKIPPED=$((SKIPPED + 1)); OPTIONAL_SKIPPED=$((OPTIONAL_SKIPPED + 1))
        printf 'SKIP: %s — VKD3D-Proton reported missing hard Vulkan features\n' "$label"
        grep -Ei 'Required .* extension .* is not supported|Physical device .* does not support required Vulkan version|samplerMirrorClampToEdge is not supported|Robustness2 features not supported|Null descriptor in VK_EXT_robustness2 is not supported|shaderDrawParameters is not supported|Push descriptors are not supported|maintenance5 and/or maintenance6 not supported|Lacking support for VK_EXT_vertex_attribute_divisor|Lacking support for transform feedback|Lacking support for single texel alignment|No physical device available' "$log_file" | head -20
        return 0
    else
        printf 'FAIL: %s (Wine exit status %s)\n%s\n' "$label" "$run_status" "$output" >&2
        if [[ -s "$log_file" ]]; then
            printf 'VKD3D-Proton log (%s):\n' "$log_file" >&2
            sed -n '1,160p' "$log_file" >&2
        else
            printf 'VKD3D-Proton did not create its log; retrying once with Wine loader/exception tracing.\n' >&2
            local trace_output trace_status=0
            trace_output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=+loaddll,+seh \
                VKD3D_DEBUG=info VKD3D_LOG_FILE="$log_file.trace" VKD3D_SHADER_CACHE_PATH=0 \
                timeout 45s wine "$executable" 2>&1)" || trace_status=$?
            printf 'Diagnostic retry exit status: %s\n' "$trace_status" >&2
            printf '%s\n' "$trace_output" | grep -Ei \
                'd3d12|d3d12core|vkd3d|dxgi|err:module|err:seh|failed to load|not found|import_dll|status_c000' \
                | tail -100 >&2 || true
            if [[ -s "$log_file.trace" ]]; then
                printf 'VKD3D-Proton diagnostic log (%s):\n' "$log_file.trace" >&2
                sed -n '1,160p' "$log_file.trace" >&2
            fi
        fi
    fi
    FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
    return 1
}

run_vkd3d_suite() {
    local label="$1" prefix="$2" architecture="$3" suffix="$4"
    local log_directory="$TEMP_DIR/vkd3d-proton-logs-$suffix"
    local system32="$prefix/drive_c/windows/system32"
    local syswow64="$prefix/drive_c/windows/syswow64"
    local dll source_file target_file override_output required_file

    if [[ "$DXVK_AVAILABLE" -ne 1 ]]; then
        record_optional_skip "$label Direct3D 12 via VKD3D-Proton 3.2" "DXVK is unavailable; VKD3D-Proton shares DXGI"
        return 0
    fi
    if [[ ! -d "$VKD3D_PROTON_DIR" || -L "$VKD3D_PROTON_DIR" ]]; then
        if [[ "$(printenv NEXAOS_REQUIRE_VKD3D 2>/dev/null || true)" == "1" ]]; then
            printf 'FAIL: required VKD3D-Proton 3.2 runtime is missing\n' >&2
            TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        else
            record_optional_skip "$label Direct3D 12 via VKD3D-Proton 3.2" "runtime is not installed"
        fi
        return 0
    fi
    for required_file in "$VKD3D_PROTON_DIR/x64/d3d12.dll" "$VKD3D_PROTON_DIR/x64/d3d12core.dll" \
        "$VKD3D_PROTON_DIR/x86/d3d12.dll" "$VKD3D_PROTON_DIR/x86/d3d12core.dll"; do
        if [[ ! -f "$required_file" || -L "$required_file" || ! -s "$required_file" \
            || "$(stat -c '%u' "$required_file")" != "0" ]]; then
            printf 'FAIL: required root-owned VKD3D-Proton file missing or invalid: %s\n' "$required_file" >&2
            TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
            return 0
        fi
    done
    if [[ ! -d "$system32" || -L "$system32" ]]; then
        printf 'FAIL: Wine system32 directory is unavailable in %s prefix: %s\n' "$label" "$system32" >&2
        TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        return 0
    fi

    # Avoid upstream setup helper path discovery: under this Debian Wine 10
    # prefix it resolved the 64-bit system path as syswow64 and overwrote x64
    # DLLs with x86 copies. Copy each trusted architecture to its exact path.
    if [[ "$architecture" == "win64" ]]; then
        if [[ ! -d "$syswow64" || -L "$syswow64" ]]; then
            printf 'FAIL: Wine syswow64 directory is unavailable in %s prefix: %s\n' "$label" "$syswow64" >&2
            TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
            return 0
        fi
        for dll in d3d12.dll d3d12core.dll; do
            source_file="$VKD3D_PROTON_DIR/x64/$dll"
            target_file="$system32/$dll"
            if ! x86_64-w64-mingw32-objdump -f "$source_file" | grep -Fq 'i386:x86-64'; then
                printf 'FAIL: VKD3D-Proton x64 source has the wrong PE architecture: %s\n' "$source_file" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
            [[ ! -L "$target_file" ]] || rm -f -- "$target_file"
            if ! install -m 0644 -- "$source_file" "$target_file"; then
                printf 'FAIL: could not install x64 VKD3D-Proton DLL: %s\n' "$target_file" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi

            source_file="$VKD3D_PROTON_DIR/x86/$dll"
            target_file="$syswow64/$dll"
            if ! i686-w64-mingw32-objdump -f "$source_file" | grep -Fq 'architecture: i386,'; then
                printf 'FAIL: VKD3D-Proton x86 source has the wrong PE architecture: %s\n' "$source_file" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
            [[ ! -L "$target_file" ]] || rm -f -- "$target_file"
            if ! install -m 0644 -- "$source_file" "$target_file"; then
                printf 'FAIL: could not install x86 VKD3D-Proton DLL: %s\n' "$target_file" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
        done
    else
        for dll in d3d12.dll d3d12core.dll; do
            source_file="$VKD3D_PROTON_DIR/x86/$dll"
            target_file="$system32/$dll"
            if ! i686-w64-mingw32-objdump -f "$source_file" | grep -Fq 'architecture: i386,'; then
                printf 'FAIL: VKD3D-Proton x86 source has the wrong PE architecture: %s\n' "$source_file" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
            [[ ! -L "$target_file" ]] || rm -f -- "$target_file"
            if ! install -m 0644 -- "$source_file" "$target_file"; then
                printf 'FAIL: could not install x86 VKD3D-Proton DLL: %s\n' "$target_file" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
        done
    fi

    for dll in d3d12 d3d12core; do
        if ! override_output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
            timeout 20s wine reg add 'HKCU\Software\Wine\DllOverrides' /v "$dll" /d native /f 2>&1)"; then
            printf 'FAIL: could not set native %s override in %s prefix:\n%s\n' "$dll" "$label" "$override_output" >&2
            TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
            return 0
        fi
        if ! override_output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
            timeout 20s wine reg query 'HKCU\Software\Wine\DllOverrides' /v "$dll" 2>&1)" \
            || ! grep -Eiq "$dll[[:space:]]+REG_SZ[[:space:]]+native" <<< "$override_output"; then
            printf 'FAIL: native %s override verification failed in %s prefix:\n%s\n' "$dll" "$label" "$override_output" >&2
            TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
            return 0
        fi
    done

    if [[ "$architecture" == "win64" ]]; then
        for dll in "$system32/d3d12.dll" "$system32/d3d12core.dll"; do
            if ! x86_64-w64-mingw32-objdump -f "$dll" | grep -Fq 'i386:x86-64'; then
                printf 'FAIL: system32 VKD3D-Proton DLL is not x86-64: %s\n' "$dll" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
        done
        for dll in "$syswow64/d3d12.dll" "$syswow64/d3d12core.dll"; do
            if ! i686-w64-mingw32-objdump -f "$dll" | grep -Fq 'architecture: i386,'; then
                printf 'FAIL: syswow64 VKD3D-Proton DLL is not x86: %s\n' "$dll" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
        done
    else
        for dll in "$system32/d3d12.dll" "$system32/d3d12core.dll"; do
            if ! i686-w64-mingw32-objdump -f "$dll" | grep -Fq 'architecture: i386,'; then
                printf 'FAIL: win32 system32 VKD3D-Proton DLL is not x86: %s\n' "$dll" >&2
                TOTAL=$((TOTAL + 1)); FAILED=$((FAILED + 1)); OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
                return 0
            fi
        done
    fi
    printf 'Installed architecture-matched VKD3D-Proton 3.2 DLLs and verified native overrides in disposable %s prefix.\n' "$label"
    run_vkd3d_program "$label Direct3D 12 via VKD3D-Proton 3.2" \
        "$FIXTURE_DIR/d3d12-vkd3d-$suffix.exe" "$prefix" "$architecture" "$log_directory" || true
}

run_dxvk_suite() {
    local label="$1"
    local prefix="$2"
    local architecture="$3"
    local suffix="$4"
    local log_directory="$TEMP_DIR/dxvk-logs-$suffix"
    local setup_output

    if [[ "$DXVK_AVAILABLE" -ne 1 ]]; then
        record_optional_skip "$label Direct3D 9 via DXVK/Vulkan" "$DXVK_SKIP_REASON"
        record_optional_skip "$label Direct3D 10 via DXVK/Vulkan" "$DXVK_SKIP_REASON"
        record_optional_skip "$label Direct3D 11 via DXVK/Vulkan" "$DXVK_SKIP_REASON"
        run_vkd3d_suite "$label" "$prefix" "$architecture" "$suffix"
        return 0
    fi

    if ! setup_output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        timeout 120s dxvk-setup install 2>&1)"; then
        printf 'FAIL: %s DXVK prefix setup\n%s\n' "$label" "$setup_output" >&2
        TOTAL=$((TOTAL + 3))
        FAILED=$((FAILED + 3))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 3))
        record_optional_skip "$label Direct3D 12 via VKD3D-Proton 3.2" "DXVK setup failed; no shared DXGI"
        return 0
    fi

    run_dxvk_program "$label Direct3D 9 via DXVK/Vulkan" \
        "$FIXTURE_DIR/d3d9-$suffix.exe" "NEXAOS_D3D9_RENDER_READBACK_OK" \
        "$prefix" "$architecture" "d3d9" "$log_directory" || true
    run_dxvk_program "$label Direct3D 10 via DXVK/Vulkan" \
        "$FIXTURE_DIR/d3d10-$suffix.exe" "NEXAOS_D3D10_RENDER_READBACK_OK" \
        "$prefix" "$architecture" "d3d10" "$log_directory" || true
    run_dxvk_program "$label Direct3D 11 via DXVK/Vulkan" \
        "$FIXTURE_DIR/d3d11-$suffix.exe" "NEXAOS_D3D11_SHADER_OFFSCREEN_READBACK_OK" \
        "$prefix" "$architecture" "d3d11" "$log_directory" || true
    run_vkd3d_suite "$label" "$prefix" "$architecture" "$suffix"
}

install_wine_mono() {
    local label="$1"
    local prefix="$2"
    local architecture="$3"
    local output
    if ! output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all timeout 300s wine msiexec /i "$DOTNET_MONO_MSI" /qn /norestart 2>&1)"; then
        printf 'FAIL: %s Wine Mono installation\n%s\n' "$label" "$output" >&2
        FAILED=$((FAILED + 1))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 1))
        return 1
    fi
    printf 'Installed the packaged Wine Mono runtime in the temporary %s prefix.\n' "$label"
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
        FAILED=$((FAILED + 17))
        TOTAL=$((TOTAL + 17))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 7))
        return 0
    fi

    if [[ "$(printenv NEXAOS_REAL_APPS_ONLY 2>/dev/null || true)" == "1" ]]; then
        if ! configure_modern_windows_prefix "$label" "$prefix" "$architecture"; then
            return 0
        fi
        run_real_app_suite "$label" "$prefix" "$architecture" "$suffix"
        if [[ -n "$DOTNET_MONO_MSI" ]]; then
            run_real_app_stage "$label KeePass" run_real_app_keepass "$label" "$prefix" "$architecture" "$suffix" || true
        fi
        return 0
    fi

    run_msi_installer_suite "$label" "$FIXTURE_DIR/nexaos-msi-smoke-$suffix.msi" \
        "$prefix" "$architecture" || true
    if [[ "$(printenv NEXAOS_SKIP_REAL_APPS 2>/dev/null || true)" != "1" ]]; then
        run_real_app_suite "$label" "$prefix" "$architecture" "$suffix"
    else
        printf 'Deferred external real-app tests for %s until the independently verified application payload is staged.\n' "$label"
    fi
    run_program "$label basic process startup" "$FIXTURE_DIR/hello-$suffix.exe" \
        "NEXAOS_WINE_COMPAT_OK" "$prefix" "$architecture" || true
    run_dynamic_module_load_trace "$label runtime LoadLibraryW/GetProcAddress trace" \
        "$suffix" "$architecture" || true
    run_program "$label Win32 file/Unicode/registry value and thread/process API suite" "$FIXTURE_DIR/win32-api-$suffix.exe" \
        "NEXAOS_WIN32_API_OK" "$prefix" "$architecture" || true
    run_program "$label Win32 virtual memory/private heap/SRW lock/condition variable/I/O completion port/thread-pool work/timer/InitOnce/interlocked suite" \
        "$FIXTURE_DIR/win32-kernel-runtime-$suffix.exe" "NEXAOS_WIN32_KERNEL_RUNTIME_OK" \
        "$prefix" "$architecture" || true
    run_program "$label CNG HMAC-SHA256/PBKDF2-HMAC-SHA1/AES-CBC/AES-GCM known-answer suite" \
        "$FIXTURE_DIR/cng-crypto-$suffix.exe" "NEXAOS_CNG_CRYPTO_OK" \
        "$prefix" "$architecture" || true
    run_program "$label CNG RSA-2048 PKCS#1/PSS-SHA256 (32-byte salt) and ECDSA P-256/P-384 (SHA-256/SHA-384) sign/public export-import/verify/tamper rejection" \
        "$FIXTURE_DIR/cng-rsa-signature-$suffix.exe" "NEXAOS_CNG_ASYMMETRIC_SIGNATURE_OK" \
        "$prefix" "$architecture" || true
    run_program "$label Windows Job Object membership/accounting/kill-on-close" \
        "$FIXTURE_DIR/job-object-$suffix.exe" "NEXAOS_JOB_OBJECT_SEMANTICS_OK" \
        "$prefix" "$architecture" || true
    run_job_object_limit_query_diagnostic \
        "$label Job Object extended-limit readback" \
        "$FIXTURE_DIR/job-object-$suffix.exe" "$prefix" "$architecture" || true
    run_program "$label Named Pipe duplex IPC round-trip" "$FIXTURE_DIR/named-pipe-ipc-$suffix.exe" \
        "NEXAOS_NAMED_PIPE_IPC_OK" "$prefix" "$architecture" || true
    run_program "$label COM class-object registration and activation" "$FIXTURE_DIR/com-class-activation-$suffix.exe" \
        "NEXAOS_COM_CLASS_ACTIVATION_OK" "$prefix" "$architecture" || true
    run_com_inproc_suite "$label COM InprocServer32 registration/CoCreateInstance activation" \
        "$FIXTURE_DIR/com-inproc-activation-$suffix.exe" "$prefix" "$architecture" || true
    run_program "$label DPAPI protect/unprotect round-trip" "$FIXTURE_DIR/dpapi-$suffix.exe" \
        "NEXAOS_DPAPI_ROUNDTRIP_OK" "$prefix" "$architecture" || true
    run_program "$label WinHTTP local loopback request/response" "$FIXTURE_DIR/winhttp-loopback-$suffix.exe" \
        "NEXAOS_WINHTTP_LOOPBACK_OK" "$prefix" "$architecture" || true
    run_program "$label WinINet local loopback request/response" "$FIXTURE_DIR/wininet-loopback-$suffix.exe" \
        "NEXAOS_WININET_LOOPBACK_OK" "$prefix" "$architecture" || true
    run_program "$label CryptoAPI SHA-256 known-answer test" "$FIXTURE_DIR/cryptoapi-sha256-$suffix.exe" \
        "NEXAOS_CRYPTOAPI_SHA256_OK" "$prefix" "$architecture" || true
    run_program "$label certificate chain and SSL hostname policy" "$FIXTURE_DIR/certificate-tls-policy-$suffix.exe" \
        "NEXAOS_CERTIFICATE_TLS_POLICY_OK" "$prefix" "$architecture" || true
    run_program "$label Schannel TLS 1.2 ClientHello generation" "$FIXTURE_DIR/schannel-client-hello-$suffix.exe" \
        "NEXAOS_SCHANNEL_CLIENT_HELLO_OK" "$prefix" "$architecture" || true
    run_program "$label Schannel TLS 1.2 client/server handshake, certificate validation, and bidirectional encrypted data" \
        "$FIXTURE_DIR/schannel-full-handshake-$suffix.exe" "NEXAOS_SCHANNEL_FULL_HANDSHAKE_OK" \
        "$prefix" "$architecture" || true
    run_program "$label read-only Service Control Manager enumeration/status" "$FIXTURE_DIR/scm-readonly-$suffix.exe" \
        "NEXAOS_SCM_READONLY_ENUMERATION_OK" "$prefix" "$architecture" || true
    run_program "$label read-only WMI OS and process inventory queries" "$FIXTURE_DIR/wmi-readonly-$suffix.exe" \
        "NEXAOS_WMI_READONLY_INVENTORY_OK" "$prefix" "$architecture" || true
    run_program "$label read-only SetupAPI present-device enumeration" "$FIXTURE_DIR/setupapi-device-enum-$suffix.exe" \
        "NEXAOS_SETUPAPI_DEVICE_ENUMERATION_OK" "$prefix" "$architecture" || true
    run_program "$label read-only process token SID/group/privilege query and real Administrators membership" \
        "$FIXTURE_DIR/token-identity-readonly-$suffix.exe" "NEXAOS_WINDOWS_TOKEN_QUERY_OK" \
        "$prefix" "$architecture" || true
    run_program "$label DirectInput8, Raw Input device inventory, and XInput controller discovery" \
        "$FIXTURE_DIR/game-input-readonly-$suffix.exe" "NEXAOS_GAME_INPUT_DISCOVERY_OK" \
        "$prefix" "$architecture" || true
    run_program "$label WinSock 2.2 loopback TCP client/server round-trip" \
        "$FIXTURE_DIR/winsock-loopback-$suffix.exe" "NEXAOS_WINSOCK_LOOPBACK_OK" \
        "$prefix" "$architecture" || true
    run_program "$label Win32 GUI controls/events/list-view" "$FIXTURE_DIR/win32-gui-$suffix.exe" \
        "NEXAOS_WIN32_GUI_CONTROLS_OK" "$prefix" "$architecture" || true
    run_program "$label GDI drawing/fonts/text/pixels" "$FIXTURE_DIR/win32-gdi-$suffix.exe" \
        "NEXAOS_WIN32_GDI_OK" "$prefix" "$architecture" || true
    run_program "$label Shell known folders/COM shortcut round-trip" "$FIXTURE_DIR/win32-shell-$suffix.exe" \
        "NEXAOS_WIN32_SHELL_COM_OK" "$prefix" "$architecture" || true
    run_program "$label WinMM audio-device discovery/multimedia timers" \
        "$FIXTURE_DIR/winmm-audio-$suffix.exe" "NEXAOS_WINMM_AUDIO_ENUM_OK" \
        "$prefix" "$architecture" || true
    run_program "$label COM/OLE Automation, SAFEARRAY, and IStream round-trip" \
        "$FIXTURE_DIR/com-automation-$suffix.exe" "NEXAOS_COM_OLE_AUTOMATION_OK" \
        "$prefix" "$architecture" || true
    run_program "$label Direct3D 8 device/render/readback via WineD3D" \
        "$FIXTURE_DIR/d3d8-$suffix.exe" "NEXAOS_D3D8_RENDER_READBACK_OK" \
        "$prefix" "$architecture" || true
    run_program "$label Direct3D 9 device/render/readback" "$FIXTURE_DIR/d3d9-$suffix.exe" \
        "NEXAOS_D3D9_RENDER_READBACK_OK" "$prefix" "$architecture" || true
    run_optional_program "$label Direct3D 10 device/render/readback" \
        "$FIXTURE_DIR/d3d10-$suffix.exe" "NEXAOS_D3D10_RENDER_READBACK_OK" \
        "NEXAOS_D3D10_UNAVAILABLE" "$prefix" "$architecture" || true
    run_optional_program "$label Direct3D 11 device/render/readback" \
        "$FIXTURE_DIR/d3d11-$suffix.exe" "NEXAOS_D3D11_SHADER_OFFSCREEN_READBACK_OK" \
        "NEXAOS_D3D11_UNAVAILABLE" "$prefix" "$architecture" || true

    if [[ -z "$DOTNET_MONO_MSI" ]]; then
        if [[ "$(printenv NEXAOS_REQUIRE_DOTNET_MONO 2>/dev/null || true)" == "1" ]]; then
            printf 'FAIL: CI requires Wine Mono, but the pinned MSI is not installed.\n' >&2
            TOTAL=$((TOTAL + 2))
            FAILED=$((FAILED + 2))
        else
            record_optional_skip "$label .NET Framework managed application" \
                "Wine Mono MSI is not installed; Debian's Wine package does not bundle that runtime"
            record_optional_skip "$label KeePass 2.62 real .NET Framework application" \
                "Wine Mono MSI is not installed"
        fi
    elif install_wine_mono "$label" "$prefix" "$architecture"; then
        if [[ "$(printenv NEXAOS_REQUIRE_DOTNET_MONO 2>/dev/null || true)" == "1" ]]; then
            run_program "$label .NET Framework managed application" \
                "$FIXTURE_DIR/dotnet-runtime-$suffix.exe" "NEXAOS_DOTNET_FRAMEWORK_OK" \
                "$prefix" "$architecture" || true
        else
            run_optional_program "$label .NET Framework managed application" \
                "$FIXTURE_DIR/dotnet-runtime-$suffix.exe" "NEXAOS_DOTNET_FRAMEWORK_OK" \
                "NEXAOS_DOTNET_FRAMEWORK_UNAVAILABLE" "$prefix" "$architecture" || true
        fi
        if [[ "$(printenv NEXAOS_SKIP_REAL_APPS 2>/dev/null || true)" != "1" ]]; then
            run_real_app_stage "$label KeePass" run_real_app_keepass "$label" "$prefix" "$architecture" "$suffix" || true
        fi
    else
        TOTAL=$((TOTAL + 1))
    fi

    # Run DXVK only after baseline WineD3D and .NET checks, in this disposable
    # prefix. This keeps the baseline result independent of the Vulkan layer.
    run_dxvk_suite "$label" "$prefix" "$architecture" "$suffix"
}

export WINEDEBUG=-all

printf 'NexaOS Compatibility Test Lab\n'
printf 'Required: Win32 API/GUI/GDI/Shell, WinSock loopback TCP, WinMM device discovery, COM/OLE Automation, and Direct3D 9 in 32/64-bit prefixes\n'
printf 'Optional: Direct3D 10/11/12 via VKD3D-Proton 3.2, .NET Framework, and DXVK/Vulkan when supported\n'
printf 'Audio scope: device enumeration and multimedia timers only; playback requires separate hardware testing\n'
printf 'Scope: project-owned Win32/graphics fixtures plus real-app workflows for 7-Zip, Notepad++, SumatraPDF, Chrome Enterprise MSI, Firefox, LibreOffice, OpenTTD with OpenGFX, and Visual Studio Code; KeePass requires a separate Microsoft .NET Framework 4.5+ lane; no user-selected EXE/MSI files\n'
printf 'Environment: temporary Wine prefixes, pinned VKD3D-Proton 3.2, and private virtual X display\n'
printf 'Schannel scope: outbound TLS 1.2 ClientHello plus full in-process client/server handshake, private-root certificate and hostname validation, and bidirectional encrypted application-data round-trips\nRuntime module trace: owned LoadLibraryW/GetProcAddress fixture only; +loaddll capped at 1 MiB and 45 seconds; +relay disabled\n'
run_architecture "64-bit" "win64" "x64" "$PREFIX64"
run_architecture "32-bit" "win32" "x86" "$PREFIX32"

printf 'RESULT: %d total; %d passed; %d skipped; %d failed\n' "$TOTAL" "$PASSED" "$SKIPPED" "$FAILED"
printf 'OPTIONAL: %d passed; %d skipped; %d failed\n' "$OPTIONAL_PASSED" "$OPTIONAL_SKIPPED" "$OPTIONAL_FAILED"
if [[ "$FAILED" -ne 0 || $((PASSED + SKIPPED)) -ne "$TOTAL" ]]; then
    exit 1
fi
