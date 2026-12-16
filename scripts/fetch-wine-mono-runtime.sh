#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "$#" -ne 1 || -z "$1" ]]; then
    printf 'Usage: %s DESTINATION_DIRECTORY\n' "$0" >&2
    exit 2
fi

DESTINATION_DIRECTORY="$1"
DESTINATION_FILE="$DESTINATION_DIRECTORY/wine-mono-10.4.1-x86.msi"
DOWNLOAD_URL="https://github.com/wine-mono/wine-mono/releases/download/wine-mono-10.4.1/wine-mono-10.4.1-x86.msi"
EXPECTED_SHA256="071f4b2887e1c97a11d791ff3d65be9429eed6dec4c2708888bfd546ba358e23"
EXPECTED_SIZE="85504000"

for command in curl sha256sum stat install mkdir mktemp; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Missing Wine Mono staging dependency: %s\n' "$command" >&2
        exit 2
    fi
done

if [[ -L "$DESTINATION_DIRECTORY" ]]; then
    printf 'Refusing a symlinked Wine Mono destination directory.\n' >&2
    exit 2
fi
install -d -m 0755 "$DESTINATION_DIRECTORY"

if [[ -e "$DESTINATION_FILE" || -L "$DESTINATION_FILE" ]]; then
    if [[ -f "$DESTINATION_FILE" && ! -L "$DESTINATION_FILE" ]] \
        && printf '%s  %s\n' "$EXPECTED_SHA256" "$DESTINATION_FILE" \
            | sha256sum --check --status; then
        printf 'Verified existing Wine Mono 10.4.1 payload: %s\n' "$DESTINATION_FILE"
        exit 0
    fi
    printf 'Refusing to overwrite an existing unverified Wine Mono payload.\n' >&2
    exit 1
fi

TEMP_FILE="$(mktemp "$DESTINATION_DIRECTORY/.wine-mono-10.4.1.XXXXXX")"
cleanup() {
    rm -f -- "$TEMP_FILE"
}
trap cleanup EXIT

curl \
    --fail \
    --location \
    --retry 3 \
    --retry-all-errors \
    --connect-timeout 20 \
    --max-time 300 \
    --output "$TEMP_FILE" \
    "$DOWNLOAD_URL"

ACTUAL_SIZE="$(stat -c '%s' "$TEMP_FILE")"
if [[ "$ACTUAL_SIZE" != "$EXPECTED_SIZE" ]]; then
    printf 'Wine Mono payload size mismatch: expected %s bytes, received %s bytes.\n' \
        "$EXPECTED_SIZE" "$ACTUAL_SIZE" >&2
    exit 1
fi

if ! printf '%s  %s\n' "$EXPECTED_SHA256" "$TEMP_FILE" \
    | sha256sum --check --status; then
    printf 'Wine Mono 10.4.1 SHA-256 verification failed.\n' >&2
    exit 1
fi

chmod 0644 "$TEMP_FILE"
install -m 0644 -- "$TEMP_FILE" "$DESTINATION_FILE"
printf 'Downloaded and SHA-256 verified Wine Mono 10.4.1: %s\n' "$DESTINATION_FILE"
