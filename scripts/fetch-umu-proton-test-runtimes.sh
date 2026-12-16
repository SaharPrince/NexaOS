#!/usr/bin/env bash
set -Eeuo pipefail

# Deterministic CI-only runtime inputs for the UMU/Proton execution smoke.
# Both SHA-256 values are pinned to the upstream artifacts used by this test.
PROTON_BUILD="UMU-Proton-11.0-2e"
PROTON_ARCHIVE="UMU-Proton-11.0-2e-x86_64.tar.gz"
PROTON_URL="https://github.com/Open-Wine-Components/umu-proton/releases/download/UMU-Proton-11.0-2e/${PROTON_ARCHIVE}"
PROTON_SHA256="6c5c2fdcef91c5c2a604625ce75008e5a3bada1a5a3317db6dbff2f33211aa9a"

STEAMRT_BUILD_ID="4.0.20261110.268882"
STEAMRT_ARCHIVE="SteamLinuxRuntime_4.tar.xz"
STEAMRT_URL="https://repo.steampowered.com/steamrt4/images/${STEAMRT_BUILD_ID}/${STEAMRT_ARCHIVE}"
# This digest was emitted by UMU 1.4.4 after it verified the same pinned archive.
STEAMRT_SHA256="44ac1a893aab6d8b602e08f36e857c1aaae268a7842731683b09db83dc627f24"

: "${HOME:?HOME must be set for the unprivileged UMU test user}"
XDG_DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}"
XDG_CACHE_HOME="${XDG_CACHE_HOME:-${HOME}/.cache}"
STEAM_COMPAT="${XDG_DATA_HOME}/Steam/compatibilitytools.d"
UMU_DATA="${XDG_DATA_HOME}/umu"
PROTON_TARGET="${STEAM_COMPAT}/${PROTON_BUILD}-x86_64"
STEAMRT_TARGET="${UMU_DATA}/steamrt4"

if [[ "$(uname -m)" != "x86_64" ]]; then
    printf 'Pinned UMU smoke runtimes are for x86_64, found %s.\n' "$(uname -m)" >&2
    exit 2
fi

for command in curl sha256sum tar mktemp mkdir mv rm; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Missing pinned UMU runtime staging dependency: %s\n' "$command" >&2
        exit 2
    fi
done

for target in "$PROTON_TARGET" "$STEAMRT_TARGET"; do
    if [[ -e "$target" || -L "$target" ]]; then
        printf 'Refusing to replace an existing UMU runtime path: %s\n' "$target" >&2
        exit 1
    fi
done

install -d -m 0755 "$STEAM_COMPAT" "$UMU_DATA"
install -d -m 0700 "$XDG_CACHE_HOME"
TEMP_DIR="$(mktemp -d "${XDG_CACHE_HOME}/nexaos-umu-runtime.XXXXXX")"
cleanup() {
    rm -rf -- "$TEMP_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

download_and_verify() {
    local url="$1"
    local destination="$2"
    local expected_sha256="$3"

    curl \
        --fail \
        --location \
        --retry 3 \
        --retry-all-errors \
        --retry-delay 3 \
        --connect-timeout 20 \
        --max-time 1200 \
        --output "$destination" \
        "$url"

    if ! printf '%s  %s\n' "$expected_sha256" "$destination" | sha256sum --check --status; then
        printf 'SHA-256 verification failed for pinned runtime asset: %s\n' "$url" >&2
        return 1
    fi
}

printf 'Fetching pinned %s...\n' "$PROTON_BUILD"
PROTON_FILE="${TEMP_DIR}/${PROTON_ARCHIVE}"
download_and_verify "$PROTON_URL" "$PROTON_FILE" "$PROTON_SHA256"

PROTON_STAGE="${TEMP_DIR}/proton-extract"
mkdir -m 0700 "$PROTON_STAGE"
tar --extract --gzip --file "$PROTON_FILE" --directory "$PROTON_STAGE" --no-same-owner
PROTON_EXTRACTED="${PROTON_STAGE}/${PROTON_BUILD}-x86_64"
if [[ ! -x "${PROTON_EXTRACTED}/proton" || ! -s "${PROTON_EXTRACTED}/toolmanifest.vdf" ]]; then
    printf 'Pinned Proton archive did not contain the expected executable and tool manifest.\n' >&2
    exit 1
fi
mv -- "$PROTON_EXTRACTED" "$PROTON_TARGET"
printf 'PASS: %s installed with its pinned SHA-256.\n' "$PROTON_BUILD"

printf 'Fetching pinned Steam Linux Runtime 4 build %s...\n' "$STEAMRT_BUILD_ID"
STEAMRT_FILE="${TEMP_DIR}/${STEAMRT_ARCHIVE}"
download_and_verify "$STEAMRT_URL" "$STEAMRT_FILE" "$STEAMRT_SHA256"

STEAMRT_STAGE="${TEMP_DIR}/steamrt-extract"
mkdir -m 0700 "$STEAMRT_STAGE"
tar --extract --xz --file "$STEAMRT_FILE" --directory "$STEAMRT_STAGE" --no-same-owner
STEAMRT_EXTRACTED="${STEAMRT_STAGE}/SteamLinuxRuntime_4"
if [[ ! -x "${STEAMRT_EXTRACTED}/pressure-vessel/bin/pv-verify" ||
      ! -d "${STEAMRT_EXTRACTED}/steamrt4_platform_${STEAMRT_BUILD_ID}" ]]; then
    printf 'Pinned Steam Linux Runtime archive did not contain the expected platform and verifier.\n' >&2
    exit 1
fi
mv -- "$STEAMRT_EXTRACTED" "$STEAMRT_TARGET"
printf 'PASS: Steam Linux Runtime 4 build %s installed with its pinned SHA-256.\n' "$STEAMRT_BUILD_ID"

printf 'PROTONPATH=%s\n' "$PROTON_TARGET"
printf 'STEAMRT_PATH=%s\n' "$STEAMRT_TARGET"
printf 'RESULT: pinned UMU/Proton and Steam Linux Runtime assets are staged.\n'
