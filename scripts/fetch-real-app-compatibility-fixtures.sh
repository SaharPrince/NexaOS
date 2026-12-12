#!/usr/bin/env bash
set -Eeuo pipefail
if [[ $# -ne 1 || -z "$1" ]]; then
    printf 'Usage: %s OUTPUT_DIRECTORY\n' "$0" >&2
    exit 2
fi
OUTPUT_DIR="$1"
TEMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TEMP_DIR"' EXIT
mkdir -p -- "$OUTPUT_DIR"

download_verified() {
    local name="$1" url="$2" sha256="$3" fallback_url="${4:-}" output="$TEMP_DIR/$1"
    if ! curl --fail --location --silent --show-error --retry 3 --retry-all-errors \
        --connect-timeout 20 --max-time 900 "$url" --output "$output"; then
        rm -f -- "$output"
        if [[ -z "$fallback_url" ]]; then
            printf 'Unable to download upstream application artifact: %s\n' "$name" >&2
            return 1
        fi
        printf 'Primary source unavailable for %s; retrying the publisher project mirror.\n' "$name" >&2
        curl --fail --location --silent --show-error --retry 3 --retry-all-errors \
            --connect-timeout 20 --max-time 900 "$fallback_url" --output "$output"
    fi
    if ! printf '%s  %s\n' "$sha256" "$output" | sha256sum --check --status; then
        printf 'SHA-256 verification failed for upstream application: %s\n' "$name" >&2
        exit 1
    fi
    install -m 0644 -- "$output" "$OUTPUT_DIR/$name"
    printf 'Verified upstream release artifact: %s\n' "$name"
}

download_verified "7z2606-x64.exe" "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe" "9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec" "https://sourceforge.net/projects/sevenzip/files/7-Zip/26.06/7z2606-x64.exe/download"
download_verified "7z2606.exe" "https://github.com/ip7z/7zip/releases/download/26.06/7z2606.exe" "5e38f80c3752de43887e7a99ad10668c14bf64dcc929a636510b54616ea7dec7" "https://sourceforge.net/projects/sevenzip/files/7-Zip/26.06/7z2606.exe/download"
download_verified "npp.8.9.9.1.Installer.x64.exe" "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.9.9.1/npp.8.9.9.1.Installer.x64.exe" "ce3267f5c4e7e42f847e00f4b20234da6150647203033cdde34a69593efc3152"
download_verified "npp.8.9.9.1.Installer.exe" "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.9.9.1/npp.8.9.9.1.Installer.exe" "8f6f564e628d35f20fdf0f38fa827f843c29b834c2e16f5e70091acac259df95"
download_verified "SumatraPDF-3.6.1-64.zip" "https://www.sumatrapdfreader.org/dl/rel/3.6.1/SumatraPDF-3.6.1-64.zip" "98b33a518d42986856d225064b0cd2d3643ecf78cbf84ab873d26cc51877a544"
download_verified "SumatraPDF-3.6.1.zip" "https://www.sumatrapdfreader.org/dl/rel/3.6.1/SumatraPDF-3.6.1.zip" "670e694a5c91633d28ab0df689b4dbf92021183cfe82270ae552cb617a0a07ed"

# KeePass 2.62 portable release; the project publishes this exact hash and size.
download_verified "KeePass-2.62.zip" "https://sourceforge.net/projects/keepass/files/KeePass%202.x/2.62/KeePass-2.62.zip/download" "49b008e4ca9e9db9cb22e1173ec0f7676235b5309d7b47213cf81010cd1bbeed"
if [[ "$(stat -c '%s' "$OUTPUT_DIR/KeePass-2.62.zip")" != "2903148" ]]; then
    printf 'KeePass 2.62 portable archive size did not match the publisher metadata.\n' >&2
    exit 1
fi

# The stable Windows Chrome Enterprise MSI is served directly by Google.
# It is versioned by Google's stable channel, so verify its Authenticode
# signature and signer identity rather than pinning a moving-file checksum.
CHROME_MSI="$TEMP_DIR/googlechromestandaloneenterprise64.msi"
curl --fail --location --silent --show-error --retry 3 --retry-all-errors \
    --connect-timeout 20 --max-time 300 \
    "https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi" \
    --output "$CHROME_MSI"
if [[ ! -s "$CHROME_MSI" ]]; then
    printf 'Google Chrome Enterprise MSI download is empty.\n' >&2
    exit 1
fi
CHROME_SIGNATURE_OUTPUT="$(osslsigncode verify -CAfile /etc/ssl/certs/ca-certificates.crt -in "$CHROME_MSI" 2>&1)" || {
    printf 'Google Chrome Enterprise MSI Authenticode verification failed.\n%s\n' "$CHROME_SIGNATURE_OUTPUT" >&2
    exit 1
}
if ! grep -Fq "Google LLC" <<< "$CHROME_SIGNATURE_OUTPUT"; then
    printf 'Google Chrome Enterprise MSI signer is not Google LLC.\n%s\n' "$CHROME_SIGNATURE_OUTPUT" >&2
    exit 1
fi
install -m 0644 -- "$CHROME_MSI" "$OUTPUT_DIR/googlechromestandaloneenterprise64.msi"
printf 'Verified Google Chrome Enterprise MSI: SHA-256 %s\n' "$(sha256sum "$OUTPUT_DIR/googlechromestandaloneenterprise64.msi" | awk '{print $1}')"

# Mozilla's official stable-channel x64 MSI is a moving release URL.
# Verify Authenticode signer identity and record the exact SHA-256 per run.
FIREFOX_MSI="$TEMP_DIR/firefox-latest-win64.msi"
curl --fail --location --silent --show-error --retry 3 --retry-all-errors \
    --connect-timeout 20 --max-time 300 \
    "https://download.mozilla.org/?product=firefox-msi-latest-ssl&os=win64&lang=en-US" \
    --output "$FIREFOX_MSI"
if [[ ! -s "$FIREFOX_MSI" ]]; then
    printf 'Mozilla Firefox stable x64 MSI download is empty.\n' >&2
    exit 1
fi
FIREFOX_SIGNATURE_OUTPUT="$(osslsigncode verify -CAfile /etc/ssl/certs/ca-certificates.crt -in "$FIREFOX_MSI" 2>&1)" || {
    printf 'Mozilla Firefox MSI Authenticode verification failed.\n%s\n' "$FIREFOX_SIGNATURE_OUTPUT" >&2
    exit 1
}
if ! grep -Fq "Mozilla Corporation" <<< "$FIREFOX_SIGNATURE_OUTPUT"; then
    printf 'Firefox MSI signer is not Mozilla Corporation.\n%s\n' "$FIREFOX_SIGNATURE_OUTPUT" >&2
    exit 1
fi
install -m 0644 -- "$FIREFOX_MSI" "$OUTPUT_DIR/firefox-latest-win64.msi"
printf 'Verified Mozilla Firefox stable x64 MSI: SHA-256 %s\n' "$(sha256sum "$OUTPUT_DIR/firefox-latest-win64.msi" | awk '{print $1}')"

# LibreOffice 26.8.3 is the stable Windows x64 MSI pinned to the official
# Document Foundation mirror-list SHA-256.
download_verified "Libreoffice_26.8.3_Win_x86-64.msi" \
    "https://download.documentfoundation.org/libreoffice/stable/26.8.3/win/x86_64/LibreOffice_26.8.3_Win_x86-64.msi" \
    "0e6918c273eabbdbbd800ee0dacbbf130a14c13c2e4cec861b06dd59e015bf94"

# OpenTTD 15.3 official Windows archives, separately pinned for x86 and x64.
download_verified "openttd-15.3-windows-winx64.zip" \
    "https://cdn.openttd.org/openttd-releases/15.3/openttd-15.3-windows-win64.zip" \
    "61c0a6a43d81008c7ff4330fb56351bbf66a980cdad041f1d0e08b51f2eeb34c"
download_verified "openttd-15.3-windows-winx86.zip" \
    "https://cdn.openttd.org/openttd-releases/15.3/openttd-15.3-windows-win32.zip" \
    "3f092edc8f381c3d2d3a59458703899da6f876345b3850a3c76c0dffe68f0e74"

# OpenGFX 8.0 is the official open-source base graphics set needed
# for a reproducible, offline OpenTTD new-game smoke test.
download_verified "opengfx-8.0-all.zip" \
    "https://cdn.openttd.org/opengfx-releases/8.0/opengfx-8.0-all.zip" \
    "43a0c1dabf39cb865394f3a6cc36d4da5c10ecfaaf55652043104806810903be"

# VS Code's official stable Windows x64 archive is a moving channel URL.
# Check archive structure, then verify Code.exe's Authenticode signer before
# staging it. Record the exact archive and executable hashes in CI output.
VSCODE_ARCHIVE="$TEMP_DIR/vscode-win32-x64-stable.zip"
curl --fail --location --silent --show-error --retry 3 --retry-all-errors \
    --connect-timeout 20 --max-time 900 \
    "https://update.code.visualstudio.com/latest/win32-x64-archive/stable" \
    --output "$VSCODE_ARCHIVE"
if [[ ! -s "$VSCODE_ARCHIVE" ]] || ! unzip -tqq "$VSCODE_ARCHIVE" >/dev/null 2>&1; then
    printf 'Visual Studio Code stable x64 archive is missing or invalid.\n' >&2
    exit 1
fi
if ! unzip -Z1 "$VSCODE_ARCHIVE" | awk '
    BEGIN { valid = 1 }
    /^\// || /^[A-Za-z]:/ { valid = 0 }
    {
        path = $0
        gsub(/\\/, "/", path)
        if (path ~ /(^|\/)\.\.(\/|$)/) valid = 0
    }
    END { if (!valid) exit 1 }
'; then
    printf 'Visual Studio Code archive contains an unsafe path.\n' >&2
    exit 1
fi
mkdir -p "$TEMP_DIR/vscode-verify"
unzip -q "$VSCODE_ARCHIVE" -d "$TEMP_DIR/vscode-verify"
VSCODE_EXE="$(find "$TEMP_DIR/vscode-verify" -type f -iname Code.exe -print -quit)"
if [[ -z "$VSCODE_EXE" || ! -s "$VSCODE_EXE" || -L "$VSCODE_EXE" ]]; then
    printf 'Visual Studio Code archive did not contain a valid Code.exe.\n' >&2
    exit 1
fi
VSCODE_SIGNATURE_OUTPUT="$(osslsigncode verify -CAfile /etc/ssl/certs/ca-certificates.crt -in "$VSCODE_EXE" 2>&1)" || {
    printf 'Visual Studio Code Code.exe Authenticode verification failed.\n%s\n' "$VSCODE_SIGNATURE_OUTPUT" >&2
    exit 1
}
if ! grep -Fq "Microsoft Corporation" <<< "$VSCODE_SIGNATURE_OUTPUT"; then
    printf 'Visual Studio Code Code.exe signer is not Microsoft Corporation.\n%s\n' "$VSCODE_SIGNATURE_OUTPUT" >&2
    exit 1
fi
install -m 0644 -- "$VSCODE_ARCHIVE" "$OUTPUT_DIR/vscode-win32-x64-stable.zip"
printf 'Verified Microsoft-signed Visual Studio Code stable x64: archive SHA-256 %s; Code.exe SHA-256 %s\n' \
    "$(sha256sum "$OUTPUT_DIR/vscode-win32-x64-stable.zip" | awk '{print $1}')" \
    "$(sha256sum "$VSCODE_EXE" | awk '{print $1}')"

printf 'Prepared checksum-verified 7-Zip, Notepad++, SumatraPDF, KeePass, LibreOffice, OpenTTD and OpenGFX fixtures plus Authenticode-verified Chrome, Firefox and Visual Studio Code in %s\n' "$OUTPUT_DIR"
