#!/usr/bin/env bash
set -Eeuo pipefail

# Fixed, root-only repair helper for the NexaOS compatibility runtime.
# It accepts component identifiers, never arbitrary paths, URLs, or package names.
readonly FETCHER_DIRECTORY="/usr/lib/nexaos/runtime-fetchers"
readonly WINE_ROOT="/usr/share/wine"
readonly UMU_CACHE="/var/cache/nexaos/runtime-components"
readonly UMU_PACKAGE="python3-umu-launcher_1.4.4-1_amd64_debian-13.deb"
readonly UMU_PACKAGE_PATH="$UMU_CACHE/$UMU_PACKAGE"
readonly SYSTEM_PATH="/usr/sbin:/usr/bin:/sbin:/bin"

export PATH="$SYSTEM_PATH"
export LANG="C.UTF-8"
export LC_ALL="C.UTF-8"
export DEBIAN_FRONTEND="noninteractive"

fail() {
    printf 'NexaOS runtime repair: %s\n' "$*" >&2
    exit 1
}

[[ "$EUID" -eq 0 ]] || fail "administrator privileges are required."
[[ "$#" -gt 0 ]] || fail "no fixed runtime component was selected."

require_secure_file() {
    local path="$1"
    [[ -f "$path" && ! -L "$path" ]] || fail "required repair file is missing or is not a regular file: $path"
    [[ "$(stat -c '%u' -- "$path")" == "0" ]] || fail "repair file is not owned by root: $path"
    local mode
    mode="$(stat -c '%a' -- "$path")"
    (( (8#$mode & 0022) == 0 )) || fail "repair file is writable by group or other users: $path"
}

require_secure_directory() {
    local path="$1"
    [[ -d "$path" && ! -L "$path" ]] || fail "runtime directory is missing or is not a real directory: $path"
    [[ "$(stat -c '%u' -- "$path")" == "0" ]] || fail "runtime directory is not owned by root: $path"
    local mode
    mode="$(stat -c '%a' -- "$path")"
    (( (8#$mode & 0022) == 0 )) || fail "runtime directory is writable by group or other users: $path"
}

safe_remove_file() {
    local path="$1"
    [[ -e "$path" || -L "$path" ]] || return 0
    [[ -f "$path" && ! -L "$path" ]] || fail "refusing to replace an unexpected runtime artifact: $path"
    require_secure_file "$path"
    rm -f -- "$path"
}

safe_remove_tree() {
    local path="$1"
    [[ -e "$path" || -L "$path" ]] || return 0
    [[ -d "$path" && ! -L "$path" ]] || fail "refusing to replace an unexpected runtime directory: $path"
    require_secure_directory "$path"
    rm -rf -- "$path"
}

for tool in /usr/bin/bash /usr/bin/curl /usr/bin/sha256sum /usr/bin/stat /usr/bin/install /usr/bin/mkdir /usr/bin/mktemp /usr/bin/rm /usr/bin/tar /usr/bin/zstd /usr/bin/dpkg-deb /usr/bin/apt-get /usr/bin/dpkg-query /usr/bin/chown /usr/bin/chmod; do
    [[ -x "$tool" ]] || fail "required system tool is missing: $tool"
    require_secure_file "$tool"
done

require_secure_directory "/usr/lib/nexaos"
require_secure_directory "$FETCHER_DIRECTORY"
for fetcher in fetch-wine-mono-runtime.sh fetch-vkd3d-proton-runtime.sh fetch-umu-runtime.sh; do
    require_secure_file "$FETCHER_DIRECTORY/$fetcher"
done

if [[ -e "$WINE_ROOT" || -L "$WINE_ROOT" ]]; then
    require_secure_directory "$WINE_ROOT"
else
    install -d -o root -g root -m 0755 -- "$WINE_ROOT"
    require_secure_directory "$WINE_ROOT"
fi

declare -A requested=()
for component in "$@"; do
    case "$component" in
        wine-mono|vkd3d-proton|umu) requested["$component"]=1 ;;
        *) fail "unsupported component identifier: $component" ;;
    esac
done

if [[ "${requested[wine-mono]:-}" == "1" ]]; then
    destination="$WINE_ROOT/mono"
    if [[ -e "$destination" || -L "$destination" ]]; then
        require_secure_directory "$destination"
    else
        install -d -o root -g root -m 0755 -- "$destination"
        require_secure_directory "$destination"
    fi
    safe_remove_file "$destination/wine-mono-10.4.1-x86.msi"
    /usr/bin/bash "$FETCHER_DIRECTORY/fetch-wine-mono-runtime.sh" "$destination"
    chown root:root -- "$destination/wine-mono-10.4.1-x86.msi"
    chmod 0644 -- "$destination/wine-mono-10.4.1-x86.msi"
fi

if [[ "${requested[vkd3d-proton]:-}" == "1" ]]; then
    destination="$WINE_ROOT/vkd3d-proton"
    if [[ -e "$destination" || -L "$destination" ]]; then
        require_secure_directory "$destination"
    else
        install -d -o root -g root -m 0755 -- "$destination"
        require_secure_directory "$destination"
    fi
    safe_remove_tree "$destination/vkd3d-proton-3.2"
    /usr/bin/bash "$FETCHER_DIRECTORY/fetch-vkd3d-proton-runtime.sh" "$destination"
    chown -R root:root -- "$destination/vkd3d-proton-3.2"
    chmod 0755 -- "$destination/vkd3d-proton-3.2"
fi

if [[ "${requested[umu]:-}" == "1" ]]; then
    require_secure_directory "/var"
    require_secure_directory "/var/cache"
    if [[ -e "/var/cache/nexaos" || -L "/var/cache/nexaos" ]]; then
        require_secure_directory "/var/cache/nexaos"
    else
        install -d -o root -g root -m 0755 -- "/var/cache/nexaos"
        require_secure_directory "/var/cache/nexaos"
    fi
    if [[ -e "$UMU_CACHE" || -L "$UMU_CACHE" ]]; then
        require_secure_directory "$UMU_CACHE"
    else
        install -d -o root -g root -m 0755 -- "$UMU_CACHE"
        require_secure_directory "$UMU_CACHE"
    fi
    safe_remove_file "$UMU_PACKAGE_PATH"
    /usr/bin/bash "$FETCHER_DIRECTORY/fetch-umu-runtime.sh" "$UMU_CACHE"
    chown root:root -- "$UMU_PACKAGE_PATH"
    chmod 0644 -- "$UMU_PACKAGE_PATH"
    /usr/bin/apt-get update
    /usr/bin/apt-get install --yes --no-install-recommends --reinstall "$UMU_PACKAGE_PATH"
    installed="$(
        /usr/bin/dpkg-query -W -f='${Status}\t${Version}\t${Architecture}' python3-umu-launcher
    )" || fail "could not verify the installed UMU package"
    [[ "$installed" == $'install ok installed\t1.4.4-1\tamd64' ]] || fail "UMU package verification failed after installation"
fi

printf 'NexaOS runtime repair completed for: %s\n' "$*"
