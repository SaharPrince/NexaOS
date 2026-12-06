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
download_verified "npp.8.9.9.1.portable.x64.zip" "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.9.9.1/npp.8.9.9.1.portable.x64.zip" "cbcefa34677e10fe6dd19802f7d6b3b9860cd6de62afeaae7680e09c51b47779"
download_verified "npp.8.9.9.1.portable.zip" "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.9.9.1/npp.8.9.9.1.portable.zip" "7b48fceec762e80c2bc781a59739403f7af8b6136ed0ffc369a2680c535ab78a"

mkdir -p -- "$OUTPUT_DIR/notepadpp-x64" "$OUTPUT_DIR/notepadpp-x86"
unzip -q "$OUTPUT_DIR/npp.8.9.9.1.portable.x64.zip" -d "$OUTPUT_DIR/notepadpp-x64"
unzip -q "$OUTPUT_DIR/npp.8.9.9.1.portable.zip" -d "$OUTPUT_DIR/notepadpp-x86"
for suffix in x64 x86; do
    app_dir="$OUTPUT_DIR/notepadpp-$suffix"
    main_exe="$(find "$app_dir" -type f -iname 'notepad++.exe' -print -quit)"
    lexer_dll="$(find "$app_dir" -type f -iname 'scilexer.dll' -print -quit)"
    if [[ -z "$main_exe" || -z "$lexer_dll" ]]; then
        printf 'Notepad++ %s package is missing its executable or Scintilla DLL\n' "$suffix" >&2
        exit 1
    fi
    if [[ "$main_exe" != "$app_dir/Notepad++.exe" ]]; then
        install -m 0644 -- "$main_exe" "$app_dir/Notepad++.exe"
    fi
    if [[ "$lexer_dll" != "$app_dir/SciLexer.dll" ]]; then
        install -m 0644 -- "$lexer_dll" "$app_dir/SciLexer.dll"
    fi
done
printf 'Prepared 7-Zip 26.06 and Notepad++ 8.9.9.1 x86/x64 CI fixtures in %s\n' "$OUTPUT_DIR"
