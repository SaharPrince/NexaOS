#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "$#" -lt 1 || "$#" -gt 2 || -z "$1" ]]; then
    printf 'Usage: %s DESTINATION_DIRECTORY [debian-13|ubuntu-noble]\n' "$0" >&2
    exit 2
fi

DESTINATION_DIRECTORY="$1"
TARGET="\${2:-debian-13}"

case "$TARGET" in
    debian-13)
        PACKAGE_NAME="python3-umu-launcher_1.4.4-1_amd64_debian-13.deb"
        EXPECTED_SHA256="602c4ac7210a54b835530f927b10c2781e51e294b1cf46448006e48fae66f232"
        ;;
    ubuntu-noble)
        PACKAGE_NAME="python3-umu-launcher_1.4.4-1_amd64_ubuntu-noble.deb"
        EXPECTED_SHA256="86b7a234f77fbcd13699654656192a12ed3852ec2bcc721506ae4f91436b3793"
        ;;
    *)
        printf 'Unsupported UMU package target: %s\n' "$TARGET" >&2
        exit 2
        ;;
esac

DESTINATION_FILE="$DESTINATION_DIRECTORY/$PACKAGE_NAME"
DOWNLOAD_URL="https://github.com/Open-Wine-Components/umu-launcher/releases/download/1.4.4/$PACKAGE_NAME"

for command in curl sha256sum install mkdir mktemp dpkg-deb; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Missing UMU staging dependency: %s\n' "$command" >&2
        exit 2
    fi
done

if [[ -L "$DESTINATION_DIRECTORY" ]]; then
    printf 'Refusing a symlinked UMU destination directory.\n' >&2
    exit 2
fi
install -d -m 0755 "$DESTINATION_DIRECTORY"

verify_package() {
    local package="$1"
    [[ -f "$package" && ! -L "$package" ]] || return 1
    printf '%s  %s\n' "$EXPECTED_SHA256" "$package" | sha256sum --check --status || return 1
    [[ "$(dpkg-deb --field "$package" Package)" == "python3-umu-launcher" ]] || return 1
    [[ "$(dpkg-deb --field "$package" Version)" == "1.4.4-1" ]] || return 1
    [[ "$(dpkg-deb --field "$package" Architecture)" == "amd64" ]] || return 1
}

if [[ -e "$DESTINATION_FILE" || -L "$DESTINATION_FILE" ]]; then
    if verify_package "$DESTINATION_FILE"; then
        printf 'Verified existing UMU 1.4.4 package for %s: %s\n' "$TARGET" "$DESTINATION_FILE"
        exit 0
    fi
    printf 'Refusing to overwrite an existing unverified UMU package.\n' >&2
    exit 1
fi

TEMP_FILE="$(mktemp "$DESTINATION_DIRECTORY/.umu-launcher-1.4.4.XXXXXX")"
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

if ! verify_package "$TEMP_FILE"; then
    printf 'UMU 1.4.4 package verification failed (checksum or Debian metadata mismatch).\n' >&2
    exit 1
fi

chmod 0644 "$TEMP_FILE"
install -m 0644 -- "$TEMP_FILE" "$DESTINATION_FILE"
printf 'Downloaded and SHA-256 verified UMU 1.4.4 for %s amd64: %s\n' "$TARGET" "$DESTINATION_FILE"
