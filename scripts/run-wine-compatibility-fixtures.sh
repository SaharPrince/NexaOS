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

for command in wine wineboot wineserver timeout stat; do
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
    win32-api-x64.exe win32-api-x86.exe \
    win32-gui-x64.exe win32-gui-x86.exe \
    win32-gdi-x64.exe win32-gdi-x86.exe \
    win32-shell-x64.exe win32-shell-x86.exe \
    d3d9-x64.exe d3d9-x86.exe \
    d3d10-x64.exe d3d10-x86.exe \
    d3d11-x64.exe d3d11-x86.exe \
    winmm-audio-x64.exe winmm-audio-x86.exe \
    com-automation-x64.exe com-automation-x86.exe \
    dotnet-runtime-x64.exe dotnet-runtime-x86.exe; do
    path="$FIXTURE_DIR/$fixture"
    if [[ ! -f "$path" || -L "$path" || ! -s "$path" ]]; then
        printf 'A required NexaOS-owned test fixture is missing or invalid: %s\n' "$fixture" >&2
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

record_optional_skip() {
    local label="$1"
    local reason="$2"
    TOTAL=$((TOTAL + 1))
    SKIPPED=$((SKIPPED + 1))
    OPTIONAL_SKIPPED=$((OPTIONAL_SKIPPED + 1))
    printf 'SKIP: %s — %s\n' "$label" "$reason"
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
    local run_status=0
    local wine_debug="-all"

    TOTAL=$((TOTAL + 1))
    mkdir -p -- "$log_directory"
    log_file="$log_directory/$(basename "$executable" .exe)_$(printf '%s' "$api").log"

    if [[ "$api" == "d3d10" ]]; then
        wine_debug="+seh,+loaddll"
        printf 'DXVK D3D10 prefix DLLs (%s):\n' "$architecture"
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
    printf 'PASS: %s (DXVK log verified)\n' "$label"
    return 0
}

repair_debian_dxvk_d3d10_symlinks() {
    local prefix="$1"
    local architecture="$2"
    local directory
    local dll
    local path
    local -a windows_directories=("$prefix/drive_c/windows/system32")

    if [[ "$architecture" == "win64" ]]; then
        windows_directories+=("$prefix/drive_c/windows/syswow64")
    fi

    # Debian dxvk 2.6+ds-1 briefly installed broken links for d3d10.dll and
    # d3d10_1.dll, which DXVK stopped shipping in upstream 2.0. The packaging
    # fix landed in 2.6.2-1. Remove only dangling symlinks from this disposable
    # prefix so Wine's builtin D3D10 front-end can forward to DXVK d3d10core.
    # Preserve regular files and valid symlinks; never touch a managed prefix.
    for directory in "\${windows_directories[@]}"; do
        for dll in d3d10.dll d3d10_1.dll; do
            path="$directory/$dll"
            if [[ -L "$path" && ! -e "$path" ]]; then
                printf 'Repairing Debian DXVK 2.6 dangling helper symlink: %s\n' "$path"
                rm -f -- "$path"
            fi
        done
    done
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
        return 0
    fi

    if ! setup_output="$(WINEPREFIX="$prefix" WINEARCH="$architecture" WINEDEBUG=-all \
        timeout 120s dxvk-setup install 2>&1)"; then
        printf 'FAIL: %s DXVK prefix setup\n%s\n' "$label" "$setup_output" >&2
        TOTAL=$((TOTAL + 3))
        FAILED=$((FAILED + 3))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 3))
        return 0
    fi

    repair_debian_dxvk_d3d10_symlinks "$prefix" "$architecture"

    run_dxvk_program "$label Direct3D 9 via DXVK/Vulkan" \
        "$FIXTURE_DIR/d3d9-$suffix.exe" "NEXAOS_D3D9_RENDER_READBACK_OK" \
        "$prefix" "$architecture" "d3d9" "$log_directory" || true
    run_dxvk_program "$label Direct3D 10 via DXVK/Vulkan" \
        "$FIXTURE_DIR/d3d10-$suffix.exe" "NEXAOS_D3D10_RENDER_READBACK_OK" \
        "$prefix" "$architecture" "d3d10" "$log_directory" || true
    run_dxvk_program "$label Direct3D 11 via DXVK/Vulkan" \
        "$FIXTURE_DIR/d3d11-$suffix.exe" "NEXAOS_D3D11_RENDER_READBACK_OK" \
        "$prefix" "$architecture" "d3d11" "$log_directory" || true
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
        FAILED=$((FAILED + 14))
        TOTAL=$((TOTAL + 14))
        OPTIONAL_FAILED=$((OPTIONAL_FAILED + 6))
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
    run_program "$label WinMM audio-device discovery/multimedia timers" \
        "$FIXTURE_DIR/winmm-audio-$suffix.exe" "NEXAOS_WINMM_AUDIO_ENUM_OK" \
        "$prefix" "$architecture" || true
    run_program "$label COM/OLE Automation, SAFEARRAY, and IStream round-trip" \
        "$FIXTURE_DIR/com-automation-$suffix.exe" "NEXAOS_COM_OLE_AUTOMATION_OK" \
        "$prefix" "$architecture" || true
    run_program "$label Direct3D 9 device/render/readback" "$FIXTURE_DIR/d3d9-$suffix.exe" \
        "NEXAOS_D3D9_RENDER_READBACK_OK" "$prefix" "$architecture" || true
    run_optional_program "$label Direct3D 10 device/render/readback" \
        "$FIXTURE_DIR/d3d10-$suffix.exe" "NEXAOS_D3D10_RENDER_READBACK_OK" \
        "NEXAOS_D3D10_UNAVAILABLE" "$prefix" "$architecture" || true
    run_optional_program "$label Direct3D 11 device/render/readback" \
        "$FIXTURE_DIR/d3d11-$suffix.exe" "NEXAOS_D3D11_RENDER_READBACK_OK" \
        "NEXAOS_D3D11_UNAVAILABLE" "$prefix" "$architecture" || true

    if [[ -z "$DOTNET_MONO_MSI" ]]; then
        record_optional_skip "$label .NET Framework managed application" \
            "Wine Mono MSI is not installed; Debian's Wine package does not bundle that runtime"
    elif install_wine_mono "$label" "$prefix" "$architecture"; then
        run_optional_program "$label .NET Framework managed application" \
            "$FIXTURE_DIR/dotnet-runtime-$suffix.exe" "NEXAOS_DOTNET_FRAMEWORK_OK" \
            "NEXAOS_DOTNET_FRAMEWORK_UNAVAILABLE" "$prefix" "$architecture" || true
    else
        TOTAL=$((TOTAL + 1))
    fi

    # Run DXVK only after baseline WineD3D and .NET checks, in this disposable
    # prefix. This keeps the baseline result independent of the Vulkan layer.
    run_dxvk_suite "$label" "$prefix" "$architecture" "$suffix"
}

export WINEDEBUG=-all

printf 'NexaOS Compatibility Test Lab\n'
printf 'Scope: 22 project-owned fixture binaries; 28 runtime checks; no user-selected EXE files\n'
printf 'Required: Win32 API/GUI/GDI/Shell, WinMM device discovery, COM/OLE Automation, and Direct3D 9 in 32/64-bit prefixes\n'
printf 'Optional: Direct3D 10/11, .NET Framework, and DXVK/Vulkan rendering when supported\n'
printf 'Audio scope: device enumeration and multimedia timers only; playback requires separate hardware testing\n'
printf 'Environment: temporary Wine prefixes and private virtual X display\n'
run_architecture "64-bit" "win64" "x64" "$PREFIX64"
run_architecture "32-bit" "win32" "x86" "$PREFIX32"

printf 'RESULT: %d total; %d passed; %d skipped; %d failed\n' "$TOTAL" "$PASSED" "$SKIPPED" "$FAILED"
printf 'OPTIONAL: %d passed; %d skipped; %d failed\n' "$OPTIONAL_PASSED" "$OPTIONAL_SKIPPED" "$OPTIONAL_FAILED"
if [[ "$FAILED" -ne 0 || $((PASSED + SKIPPED)) -ne "$TOTAL" ]]; then
    exit 1
fi
