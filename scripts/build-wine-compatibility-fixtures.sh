#!/usr/bin/env bash
set -Eeuo pipefail

if [[ $# -ne 1 || -z "$1" ]]; then
    printf 'Usage: %s OUTPUT_DIRECTORY\n' "$0" >&2
    exit 2
fi

ROOT_DIR="$(cd -- "$(dirname -- "$BASH_SOURCE")/.." && pwd)"
OUTPUT_DIR="$1"

for command in x86_64-w64-mingw32-gcc i686-w64-mingw32-gcc x86_64-w64-mingw32-g++ i686-w64-mingw32-g++ mcs wixl; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Missing Windows fixture build dependency: %s\n' "$command" >&2
        exit 2
    fi
done

HELLO_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/hello.c"
DYNAMIC_LOAD_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/dynamic_load_smoke.c"
DYNAMIC_DLL_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/nexaos_dynamic_probe.c"
API_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/win32_api_smoke.c"
KERNEL_RUNTIME_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/win32_kernel_runtime_smoke.c"
CNG_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/cng_crypto_smoke.c"
CNG_RSA_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/cng_rsa_signature_smoke.c"
JOB_OBJECT_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/job_object_smoke.c"
NAMED_PIPE_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/named_pipe_ipc_smoke.c"
COM_CLASS_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/com_class_activation_smoke.c"
COM_INPROC_DLL_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/com_inproc_server_smoke.c"
COM_INPROC_ACTIVATION_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/com_inproc_activation_smoke.c"
DPAPI_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/dpapi_smoke.c"
WINHTTP_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/winhttp_loopback_smoke.c"
WININET_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/wininet_loopback_smoke.c"
CRYPTOAPI_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/cryptoapi_sha256_smoke.c"
CERT_TLS_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/certificate_tls_policy_smoke.c"
SCHANNEL_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/schannel_client_hello_smoke.c"
SCHANNEL_FULL_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/schannel_full_handshake_smoke.c"
SCM_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/scm_readonly_smoke.c"
SCM_LIFECYCLE_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/scm_service_lifecycle_smoke.c"
WMI_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/wmi_readonly_smoke.c"
SETUPAPI_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/setupapi_device_enum_smoke.c"
TOKEN_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/token_identity_readonly_smoke.c"
GAME_INPUT_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/game_input_readonly_smoke.c"
GUI_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/win32_gui_smoke.c"
GDI_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/win32_gdi_smoke.c"
SHELL_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/win32_shell_smoke.c"
WINSOCK_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/winsock_loopback_smoke.c"
D3D8_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/d3d8_smoke.c"
D3D9_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/d3d9_smoke.c"
D3D10_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/d3d10_smoke.c"
D3D11_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/d3d11_smoke.c"
D3D12_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/d3d12_vkd3d_smoke.cpp"
AUDIO_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/winmm_audio_smoke.c"
AUTOMATION_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/com_automation_smoke.c"
DOTNET_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/dotnet_runtime_smoke.cs"
REAL_APP_WINDOW_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/real_app_window_smoke.c"
DOTNET_REAL_APP_WINDOW_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/dotnet_real_app_window_smoke.c"
PDF_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/compatibility-smoke.pdf"
MSI_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/nexaos-msi-smoke.wxs"
MSI_MARKER_SOURCE="$ROOT_DIR/engine/windows-compat/tests/fixtures/nexaos-msi-marker.txt"

for source in "$HELLO_SOURCE" "$DYNAMIC_LOAD_SOURCE" "$DYNAMIC_DLL_SOURCE" "$API_SOURCE" "$KERNEL_RUNTIME_SOURCE" "$CNG_SOURCE" "$CNG_RSA_SOURCE" "$JOB_OBJECT_SOURCE" "$NAMED_PIPE_SOURCE" "$COM_CLASS_SOURCE" "$COM_INPROC_DLL_SOURCE" "$COM_INPROC_ACTIVATION_SOURCE" "$DPAPI_SOURCE" "$WINHTTP_SOURCE" "$WININET_SOURCE" "$CRYPTOAPI_SOURCE" "$CERT_TLS_SOURCE" "$SCM_SOURCE" "$SCM_LIFECYCLE_SOURCE" "$WMI_SOURCE" "$SETUPAPI_SOURCE" "$TOKEN_SOURCE" "$GAME_INPUT_SOURCE" "$SCHANNEL_SOURCE" "$SCHANNEL_FULL_SOURCE" "$GUI_SOURCE" "$GDI_SOURCE" "$SHELL_SOURCE" "$WINSOCK_SOURCE" "$D3D8_SOURCE" "$D3D9_SOURCE" "$D3D10_SOURCE" "$D3D11_SOURCE" "$D3D12_SOURCE" "$AUDIO_SOURCE" "$AUTOMATION_SOURCE" "$DOTNET_SOURCE" "$REAL_APP_WINDOW_SOURCE" "$DOTNET_REAL_APP_WINDOW_SOURCE" "$PDF_SOURCE" "$MSI_SOURCE" "$MSI_MARKER_SOURCE"; do
    if [[ ! -s "$source" ]]; then
        printf 'Wine compatibility fixture source is missing: %s\n' "$source" >&2
        exit 2
    fi
done

mkdir -p -- "$OUTPUT_DIR"
x86_64-w64-mingw32-gcc -static -O2 "$HELLO_SOURCE" -o "$OUTPUT_DIR/hello-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$HELLO_SOURCE" -o "$OUTPUT_DIR/hello-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$DYNAMIC_LOAD_SOURCE" -o "$OUTPUT_DIR/dynamic-load-smoke-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$DYNAMIC_LOAD_SOURCE" -o "$OUTPUT_DIR/dynamic-load-smoke-x86.exe"
x86_64-w64-mingw32-gcc -shared -O2 "$DYNAMIC_DLL_SOURCE" -o "$OUTPUT_DIR/nexaos-dynamic-probe-x64.dll"
i686-w64-mingw32-gcc -shared -O2 "$DYNAMIC_DLL_SOURCE" -o "$OUTPUT_DIR/nexaos-dynamic-probe-x86.dll"
x86_64-w64-mingw32-gcc -static -O2 "$API_SOURCE" -ladvapi32 -lbcrypt -o "$OUTPUT_DIR/win32-api-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$API_SOURCE" -ladvapi32 -lbcrypt -o "$OUTPUT_DIR/win32-api-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$KERNEL_RUNTIME_SOURCE" -o "$OUTPUT_DIR/win32-kernel-runtime-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$KERNEL_RUNTIME_SOURCE" -o "$OUTPUT_DIR/win32-kernel-runtime-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$CNG_SOURCE" -lbcrypt -o "$OUTPUT_DIR/cng-crypto-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$CNG_SOURCE" -lbcrypt -o "$OUTPUT_DIR/cng-crypto-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$CNG_RSA_SOURCE" -lbcrypt -o "$OUTPUT_DIR/cng-rsa-signature-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$CNG_RSA_SOURCE" -lbcrypt -o "$OUTPUT_DIR/cng-rsa-signature-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$JOB_OBJECT_SOURCE" -o "$OUTPUT_DIR/job-object-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$JOB_OBJECT_SOURCE" -o "$OUTPUT_DIR/job-object-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$NAMED_PIPE_SOURCE" -o "$OUTPUT_DIR/named-pipe-ipc-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$NAMED_PIPE_SOURCE" -o "$OUTPUT_DIR/named-pipe-ipc-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$COM_CLASS_SOURCE" -lole32 -luuid -o "$OUTPUT_DIR/com-class-activation-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$COM_CLASS_SOURCE" -lole32 -luuid -o "$OUTPUT_DIR/com-class-activation-x86.exe"
x86_64-w64-mingw32-gcc -shared -O2 "$COM_INPROC_DLL_SOURCE" -lole32 -luuid -Wl,--add-stdcall-alias -o "$OUTPUT_DIR/com-inproc-server-probe-x64.dll"
i686-w64-mingw32-gcc -shared -O2 "$COM_INPROC_DLL_SOURCE" -lole32 -luuid -Wl,--add-stdcall-alias -o "$OUTPUT_DIR/com-inproc-server-probe-x86.dll"
x86_64-w64-mingw32-gcc -static -O2 "$COM_INPROC_ACTIVATION_SOURCE" -ladvapi32 -lole32 -luuid -o "$OUTPUT_DIR/com-inproc-activation-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$COM_INPROC_ACTIVATION_SOURCE" -ladvapi32 -lole32 -luuid -o "$OUTPUT_DIR/com-inproc-activation-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$DPAPI_SOURCE" -lcrypt32 -o "$OUTPUT_DIR/dpapi-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$DPAPI_SOURCE" -lcrypt32 -o "$OUTPUT_DIR/dpapi-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$WINHTTP_SOURCE" -lwinhttp -lws2_32 -o "$OUTPUT_DIR/winhttp-loopback-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$WINHTTP_SOURCE" -lwinhttp -lws2_32 -o "$OUTPUT_DIR/winhttp-loopback-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$WININET_SOURCE" -lwininet -lws2_32 -o "$OUTPUT_DIR/wininet-loopback-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$WININET_SOURCE" -lwininet -lws2_32 -o "$OUTPUT_DIR/wininet-loopback-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$CRYPTOAPI_SOURCE" -ladvapi32 -o "$OUTPUT_DIR/cryptoapi-sha256-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$CRYPTOAPI_SOURCE" -ladvapi32 -o "$OUTPUT_DIR/cryptoapi-sha256-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$CERT_TLS_SOURCE" -lcrypt32 -o "$OUTPUT_DIR/certificate-tls-policy-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$CERT_TLS_SOURCE" -lcrypt32 -o "$OUTPUT_DIR/certificate-tls-policy-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$SCHANNEL_SOURCE" -lsecur32 -lcrypt32 -o "$OUTPUT_DIR/schannel-client-hello-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$SCHANNEL_SOURCE" -lsecur32 -lcrypt32 -o "$OUTPUT_DIR/schannel-client-hello-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$SCHANNEL_FULL_SOURCE" -lsecur32 -lcrypt32 -ladvapi32 -o "$OUTPUT_DIR/schannel-full-handshake-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$SCHANNEL_FULL_SOURCE" -lsecur32 -lcrypt32 -ladvapi32 -o "$OUTPUT_DIR/schannel-full-handshake-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$SCM_SOURCE" -ladvapi32 -o "$OUTPUT_DIR/scm-readonly-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$SCM_SOURCE" -ladvapi32 -o "$OUTPUT_DIR/scm-readonly-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$SCM_LIFECYCLE_SOURCE" -ladvapi32 -o "$OUTPUT_DIR/scm-service-lifecycle-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$SCM_LIFECYCLE_SOURCE" -ladvapi32 -o "$OUTPUT_DIR/scm-service-lifecycle-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$WMI_SOURCE" -lole32 -loleaut32 -lwbemuuid -o "$OUTPUT_DIR/wmi-readonly-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$WMI_SOURCE" -lole32 -loleaut32 -lwbemuuid -o "$OUTPUT_DIR/wmi-readonly-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$SETUPAPI_SOURCE" -lsetupapi -ladvapi32 -o "$OUTPUT_DIR/setupapi-device-enum-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$SETUPAPI_SOURCE" -lsetupapi -ladvapi32 -o "$OUTPUT_DIR/setupapi-device-enum-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$TOKEN_SOURCE" -ladvapi32 -o "$OUTPUT_DIR/token-identity-readonly-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$TOKEN_SOURCE" -ladvapi32 -o "$OUTPUT_DIR/token-identity-readonly-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$GAME_INPUT_SOURCE" -ldinput8 -ldxguid -lole32 -luuid -luser32 -o "$OUTPUT_DIR/game-input-readonly-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$GAME_INPUT_SOURCE" -ldinput8 -ldxguid -lole32 -luuid -luser32 -o "$OUTPUT_DIR/game-input-readonly-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$GUI_SOURCE" -lcomctl32 -luser32 -o "$OUTPUT_DIR/win32-gui-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$GUI_SOURCE" -lcomctl32 -luser32 -o "$OUTPUT_DIR/win32-gui-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$GDI_SOURCE" -lgdi32 -luser32 -o "$OUTPUT_DIR/win32-gdi-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$GDI_SOURCE" -lgdi32 -luser32 -o "$OUTPUT_DIR/win32-gdi-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$SHELL_SOURCE" -lshell32 -lole32 -luuid -o "$OUTPUT_DIR/win32-shell-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$SHELL_SOURCE" -lshell32 -lole32 -luuid -o "$OUTPUT_DIR/win32-shell-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$WINSOCK_SOURCE" -lws2_32 -o "$OUTPUT_DIR/winsock-loopback-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$WINSOCK_SOURCE" -lws2_32 -o "$OUTPUT_DIR/winsock-loopback-x86.exe"

# D3D8 is resolved at runtime so the fixture does not depend on a MinGW
# import library that is not shipped by all cross-compiler distributions.
x86_64-w64-mingw32-gcc -static -O2 "$D3D8_SOURCE" -luser32 -o "$OUTPUT_DIR/d3d8-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$D3D8_SOURCE" -luser32 -o "$OUTPUT_DIR/d3d8-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$D3D9_SOURCE" -ld3d9 -luser32 -o "$OUTPUT_DIR/d3d9-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$D3D9_SOURCE" -ld3d9 -luser32 -o "$OUTPUT_DIR/d3d9-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$D3D10_SOURCE" -o "$OUTPUT_DIR/d3d10-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$D3D10_SOURCE" -o "$OUTPUT_DIR/d3d10-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$D3D11_SOURCE" -ld3d11 -o "$OUTPUT_DIR/d3d11-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$D3D11_SOURCE" -ld3d11 -o "$OUTPUT_DIR/d3d11-x86.exe"
x86_64-w64-mingw32-g++ -static -O2 "$D3D12_SOURCE" -ld3d12 -ldxgi -o "$OUTPUT_DIR/d3d12-vkd3d-x64.exe"
i686-w64-mingw32-g++ -static -O2 "$D3D12_SOURCE" -ld3d12 -ldxgi -o "$OUTPUT_DIR/d3d12-vkd3d-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$AUDIO_SOURCE" -lwinmm -o "$OUTPUT_DIR/winmm-audio-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$AUDIO_SOURCE" -lwinmm -o "$OUTPUT_DIR/winmm-audio-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$AUTOMATION_SOURCE" -lole32 -loleaut32 -luuid -o "$OUTPUT_DIR/com-automation-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$AUTOMATION_SOURCE" -lole32 -loleaut32 -luuid -o "$OUTPUT_DIR/com-automation-x86.exe"
mcs -optimize+ -platform:x64 -out:"$OUTPUT_DIR/dotnet-runtime-x64.exe" "$DOTNET_SOURCE"
mcs -optimize+ -platform:x86 -out:"$OUTPUT_DIR/dotnet-runtime-x86.exe" "$DOTNET_SOURCE"
x86_64-w64-mingw32-gcc -static -O2 "$REAL_APP_WINDOW_SOURCE" -luser32 -o "$OUTPUT_DIR/real-app-window-smoke-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$REAL_APP_WINDOW_SOURCE" -luser32 -o "$OUTPUT_DIR/real-app-window-smoke-x86.exe"
x86_64-w64-mingw32-gcc -static -O2 "$DOTNET_REAL_APP_WINDOW_SOURCE" -luser32 -o "$OUTPUT_DIR/dotnet-real-app-window-smoke-x64.exe"
i686-w64-mingw32-gcc -static -O2 "$DOTNET_REAL_APP_WINDOW_SOURCE" -luser32 -o "$OUTPUT_DIR/dotnet-real-app-window-smoke-x86.exe"
install -m 0644 -- "$PDF_SOURCE" "$OUTPUT_DIR/compatibility-smoke.pdf"

# Fixed owned MSI packages contain one text marker file, no custom actions,
# and no executable payloads. Select the correct Program Files folder for
# each package architecture.
wixl -a x64 -D "ProgramFilesFolder=ProgramFiles64Folder" -D "Win64=yes" \
    -D "SourceDir=$ROOT_DIR/engine/windows-compat/tests/fixtures" \
    -o "$OUTPUT_DIR/nexaos-msi-smoke-x64.msi" "$MSI_SOURCE"
wixl -a x86 -D "ProgramFilesFolder=ProgramFilesFolder" -D "Win64=no" \
    -D "SourceDir=$ROOT_DIR/engine/windows-compat/tests/fixtures" \
    -o "$OUTPUT_DIR/nexaos-msi-smoke-x86.msi" "$MSI_SOURCE"

FIXTURE_COUNT=0
for fixture in \
    hello-x64.exe hello-x86.exe \
    dynamic-load-smoke-x64.exe dynamic-load-smoke-x86.exe \
    win32-api-x64.exe win32-api-x86.exe \
    win32-kernel-runtime-x64.exe win32-kernel-runtime-x86.exe \
    cng-crypto-x64.exe cng-crypto-x86.exe \
    job-object-x64.exe job-object-x86.exe \
    named-pipe-ipc-x64.exe named-pipe-ipc-x86.exe \
    com-class-activation-x64.exe com-class-activation-x86.exe \
    com-inproc-activation-x64.exe com-inproc-activation-x86.exe \
    dpapi-x64.exe dpapi-x86.exe \
    winhttp-loopback-x64.exe winhttp-loopback-x86.exe \
    wininet-loopback-x64.exe wininet-loopback-x86.exe \
    cryptoapi-sha256-x64.exe cryptoapi-sha256-x86.exe \
    certificate-tls-policy-x64.exe certificate-tls-policy-x86.exe \
wmi-readonly-x64.exe wmi-readonly-x86.exe \
setupapi-device-enum-x64.exe setupapi-device-enum-x86.exe \
token-identity-readonly-x64.exe token-identity-readonly-x86.exe \
game-input-readonly-x64.exe game-input-readonly-x86.exe \
    schannel-full-handshake-x64.exe schannel-full-handshake-x86.exe \
    scm-service-lifecycle-x64.exe scm-service-lifecycle-x86.exe \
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
    dotnet-real-app-window-smoke-x64.exe dotnet-real-app-window-smoke-x86.exe; do
    if [[ ! -s "$OUTPUT_DIR/$fixture" ]]; then
        printf 'Fixture compilation produced no executable: %s\n' "$fixture" >&2
        exit 1
    fi
    chmod 0644 "$OUTPUT_DIR/$fixture"
    FIXTURE_COUNT=$((FIXTURE_COUNT + 1))
done

for module in nexaos-dynamic-probe-x64.dll nexaos-dynamic-probe-x86.dll \
    com-inproc-server-probe-x64.dll com-inproc-server-probe-x86.dll; do
    if [[ ! -s "$OUTPUT_DIR/$module" ]]; then
        printf 'Dynamic module fixture compilation produced no DLL: %s\n' "$module" >&2
        exit 1
    fi
    chmod 0644 "$OUTPUT_DIR/$module"
done

for module in com-inproc-server-probe-x64.dll com-inproc-server-probe-x86.dll; do
    exports="$(x86_64-w64-mingw32-objdump -p "$OUTPUT_DIR/$module")"
    for symbol in DllGetClassObject DllCanUnloadNow; do
        if ! grep -Fq "$symbol" <<< "$exports"; then
            printf 'COM in-process server export is missing: %s from %s\n' "$symbol" "$module" >&2
            exit 1
        fi
    done
done

for installer in nexaos-msi-smoke-x64.msi nexaos-msi-smoke-x86.msi; do
    if [[ ! -s "$OUTPUT_DIR/$installer" ]]; then
        printf 'MSI fixture build produced no package: %s\n' "$installer" >&2
        exit 1
    fi
    chmod 0644 "$OUTPUT_DIR/$installer"
done

printf 'Built %d NexaOS-owned PE fixtures and 2 MSI installer fixtures in %s\n' "$FIXTURE_COUNT" "$OUTPUT_DIR"
