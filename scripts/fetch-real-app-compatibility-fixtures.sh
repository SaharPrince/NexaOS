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
    local name="$1" url="$2" sha256="$3" output="$TEMP_DIR/$1"
    curl --fail --location --silent --show-error --retry 3 --retry-all-errors \
        --connect-timeout 20 --max-time 180 "$url" --output "$output"
    if ! printf '%s  %s\n' "$sha256" "$output" | sha256sum --check --status; then
        printf 'SHA-256 verification failed for upstream application: %s\n' "$name" >&2
        exit 1
    fi
    install -m 0644 -- "$output" "$OUTPUT_DIR/$name"
    printf 'Verified upstream release artifact: %s\n' "$name"
}

download_verified "7z2606-x64.exe" "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe" "9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec"
download_verified "7z2606.exe" "https://github.com/ip7z/7zip/releases/download/26.06/7z2606.exe" "5e38f80c3752de43887e7a99ad10668c14bf64dcc929a636510b54616ea7dec7"
download_verified "npp.8.9.9.1.Installer.x64.exe" "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.9.9.1/npp.8.9.9.1.Installer.x64.exe" "ce3267f5c4e7e42f847e00f4b20234da6150647203033cdde34a69593efc3152"
download_verified "npp.8.9.9.1.Installer.exe" "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.9.9.1/npp.8.9.9.1.Installer.exe" "8f6f564e628d35f20fdf0f38fa827f843c29b834c2e16f5e70091acac259df95"

printf 'Prepared checksum-verified 7-Zip 26.06 and Notepad++ 8.9.9.1 installers for x86/x64 CI tests in %s\n' "$OUTPUT_DIR"
