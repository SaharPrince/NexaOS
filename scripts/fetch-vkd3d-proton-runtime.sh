#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "$#" -ne 1 || -z "$1" ]]; then printf 'Usage: %s DESTINATION_DIRECTORY\n' "$0" >&2; exit 2; fi
DESTINATION_DIRECTORY="$1"
VERSION="3.2"
RUNTIME_NAME="vkd3d-proton-$VERSION"
RUNTIME_DIRECTORY="$DESTINATION_DIRECTORY/$RUNTIME_NAME"
DOWNLOAD_URL="https://github.com/HansKristian-Work/vkd3d-proton/releases/download/v$VERSION/$RUNTIME_NAME.tar.zst"
EXPECTED_SHA256="48c7bec7ce0846d045d97998a66a9d1a34bc7643ef6dae75a3cb81e810d08d9b"
EXPECTED_SIZE="5739576"
for command in curl sha256sum stat tar zstd install mkdir mktemp mv; do
  command -v "$command" >/dev/null 2>&1 || { printf 'Missing dependency: %s\n' "$command" >&2; exit 2; }
done
[[ ! -L "$DESTINATION_DIRECTORY" ]] || { printf 'Refusing symlinked destination.\n' >&2; exit 2; }
install -d -m 0755 "$DESTINATION_DIRECTORY"
[[ ! -e "$RUNTIME_DIRECTORY" && ! -L "$RUNTIME_DIRECTORY" ]] || { printf 'Refusing to overwrite runtime.\n' >&2; exit 1; }
TEMP_DIRECTORY="$(mktemp -d "$DESTINATION_DIRECTORY/.$RUNTIME_NAME.XXXXXX")"
cleanup() { rm -rf -- "$TEMP_DIRECTORY"; }
trap cleanup EXIT
ARCHIVE="$TEMP_DIRECTORY/$RUNTIME_NAME.tar.zst"
EXTRACTED="$TEMP_DIRECTORY/extracted"
mkdir -m 0700 "$EXTRACTED"
curl --fail --location --retry 3 --retry-all-errors --connect-timeout 20 --max-time 300 --output "$ARCHIVE" "$DOWNLOAD_URL"
[[ "$(stat -c '%s' "$ARCHIVE")" == "$EXPECTED_SIZE" ]] || { printf 'Archive size mismatch.\n' >&2; exit 1; }
printf '%s  %s\n' "$EXPECTED_SHA256" "$ARCHIVE" | sha256sum --check --status || { printf 'VKD3D-Proton SHA-256 mismatch.\n' >&2; exit 1; }
tar --zstd --no-same-owner -xf "$ARCHIVE" -C "$EXTRACTED"
PAYLOAD="$EXTRACTED/$RUNTIME_NAME"
[[ -d "$PAYLOAD" && ! -L "$PAYLOAD" ]] || { printf 'Unexpected archive layout.\n' >&2; exit 1; }
for f in setup_vkd3d_proton.sh x64/d3d12.dll x64/d3d12core.dll x86/d3d12.dll x86/d3d12core.dll; do
  [[ -f "$PAYLOAD/$f" && ! -L "$PAYLOAD/$f" && -s "$PAYLOAD/$f" ]] || { printf 'Invalid payload file: %s\n' "$f" >&2; exit 1; }
done
chmod 0644 "$PAYLOAD/x64/d3d12.dll" "$PAYLOAD/x64/d3d12core.dll" "$PAYLOAD/x86/d3d12.dll" "$PAYLOAD/x86/d3d12core.dll"
chmod 0755 "$PAYLOAD/setup_vkd3d_proton.sh"
mv -- "$PAYLOAD" "$RUNTIME_DIRECTORY"
printf 'Downloaded and SHA-256 verified VKD3D-Proton %s: %s\n' "$VERSION" "$RUNTIME_DIRECTORY"
