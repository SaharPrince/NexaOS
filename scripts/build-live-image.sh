#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/desktop/live-build"
ARTIFACT_DIR="$ROOT_DIR/artifacts"

SESSION_SMOKE_SCRIPT_DEST="$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos-session-smoke.py"
SESSION_SMOKE_LAUNCHER_DEST="$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos-session-smoke-launcher.sh"
SESSION_SMOKE_ENTRY_DEST="$BUILD_DIR/config/includes.chroot/etc/xdg/autostart/nexaos-session-smoke.desktop"
SESSION_SMOKE_DIAG_SCRIPT_DEST="$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos-session-smoke-system-diagnostic.sh"
SESSION_SMOKE_DIAG_SERVICE_DEST="$BUILD_DIR/config/includes.chroot/etc/systemd/system/nexaos-session-smoke-diagnostic.service"
SESSION_SMOKE_DIAG_WANTS_DEST="$BUILD_DIR/config/includes.chroot/etc/systemd/system/graphical.target.wants/nexaos-session-smoke-diagnostic.service"
SESSION_SMOKE_UDEV_RULE_DEST="$BUILD_DIR/config/includes.chroot/etc/udev/rules.d/99-nexaos-session-smoke.rules"
SESSION_SMOKE_SCRIPT_STAGED=0
SESSION_SMOKE_LAUNCHER_STAGED=0
SESSION_SMOKE_ENTRY_STAGED=0
SESSION_SMOKE_DIAG_SCRIPT_STAGED=0
SESSION_SMOKE_DIAG_SERVICE_STAGED=0
SESSION_SMOKE_DIAG_WANTS_STAGED=0
SESSION_SMOKE_UDEV_RULE_STAGED=0
COMPAT_FIXTURES_DEST="$BUILD_DIR/config/includes.chroot/usr/share/nexaos/compat-tests"
COMPAT_FIXTURES_STAGED=0
WINE_MONO_DIRECTORY="$BUILD_DIR/config/includes.chroot/usr/share/wine/mono"
WINE_MONO_MSI="$WINE_MONO_DIRECTORY/wine-mono-10.4.1-x86.msi"
WINE_MONO_STAGED=0
VKD3D_PROTON_DIRECTORY="$BUILD_DIR/config/includes.chroot/usr/share/wine/vkd3d-proton"
VKD3D_PROTON_RUNTIME="$VKD3D_PROTON_DIRECTORY/vkd3d-proton-3.2"
VKD3D_PROTON_STAGED=0
UMU_PACKAGE_DIRECTORY="$BUILD_DIR/config/packages.chroot"
UMU_PACKAGE_NAME="python3-umu-launcher_1.4.4-1_amd64_debian-13.deb"
UMU_PACKAGE_DEST="$UMU_PACKAGE_DIRECTORY/$UMU_PACKAGE_NAME"
UMU_PACKAGE_STAGED=0
UMU_PACKAGE_DIRECTORY_STAGED=0
cleanup_session_smoke() {
    if [[ "$SESSION_SMOKE_SCRIPT_STAGED" == "1" ]]; then
        rm -f -- "$SESSION_SMOKE_SCRIPT_DEST"
    fi
    if [[ "$SESSION_SMOKE_LAUNCHER_STAGED" == "1" ]]; then
        rm -f -- "$SESSION_SMOKE_LAUNCHER_DEST"
    fi
    if [[ "$SESSION_SMOKE_ENTRY_STAGED" == "1" ]]; then
        rm -f -- "$SESSION_SMOKE_ENTRY_DEST"
    fi
    if [[ "$SESSION_SMOKE_DIAG_SCRIPT_STAGED" == "1" ]]; then
        rm -f -- "$SESSION_SMOKE_DIAG_SCRIPT_DEST"
    fi
    if [[ "$SESSION_SMOKE_DIAG_SERVICE_STAGED" == "1" ]]; then
        rm -f -- "$SESSION_SMOKE_DIAG_SERVICE_DEST"
    fi
    if [[ "$SESSION_SMOKE_DIAG_WANTS_STAGED" == "1" ]]; then
        rm -f -- "$SESSION_SMOKE_DIAG_WANTS_DEST"
    fi
    if [[ "$SESSION_SMOKE_UDEV_RULE_STAGED" == "1" ]]; then
        rm -f -- "$SESSION_SMOKE_UDEV_RULE_DEST"
    fi
    if [[ "$COMPAT_FIXTURES_STAGED" == "1" ]]; then
        rm -f -- "$COMPAT_FIXTURES_DEST"/*.exe
        rmdir -- "$COMPAT_FIXTURES_DEST" 2>/dev/null || true
    fi
    if [[ "$WINE_MONO_STAGED" == "1" ]]; then
        rm -f -- "$WINE_MONO_MSI"
        rmdir -- "$WINE_MONO_DIRECTORY" 2>/dev/null || true
    fi
    if [[ "$VKD3D_PROTON_STAGED" == "1" ]]; then
        sudo rm -rf -- "$VKD3D_PROTON_RUNTIME"
        rmdir -- "$VKD3D_PROTON_DIRECTORY" 2>/dev/null || true
    fi
    if [[ "$UMU_PACKAGE_STAGED" == "1" ]]; then
        rm -f -- "$UMU_PACKAGE_DEST"
    fi
    if [[ "$UMU_PACKAGE_DIRECTORY_STAGED" == "1" ]]; then
        rmdir -- "$UMU_PACKAGE_DIRECTORY" 2>/dev/null || true
    fi
}
trap cleanup_session_smoke EXIT

for command in lb sudo find sha256sum cargo curl zstd dpkg-deb; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Required command not found: %s\n' "$command" >&2
        exit 1
    fi
done

if [[ ! -f "$BUILD_DIR/config/package-lists/nexaos-desktop.list.chroot" ]]; then
    printf 'Desktop package list is missing.\n' >&2
    exit 1
fi

python3 "$ROOT_DIR/scripts/update-anti-cheat-catalogue.py" --check
python3 "$ROOT_DIR/scripts/nexaos_anticheat_registry.py" --registry "$ROOT_DIR/data/anti-cheat/vendor-registry.json" --json > /dev/null

for source in nexaos_welcome.py nexaos_file_browser.py nexaos_task_manager.py nexaos_compatibility.py nexaos_compatibility_lab.py nexaos_anticheat_catalog.py nexaos_known_app_profiles.py nexaos_anticheat_readiness.py nexaos_anticheat_registry.py nexaos_prefix_manager.py nexaos_compat_runtime.py nexaos_runtime_manager.py nexaos_app_inspector.py nexaos_compat_launchers.py nexaos_windows_apps.py; do
    if [[ ! -s "$ROOT_DIR/desktop/nexaos-welcome/$source" ]]; then
        printf 'NexaOS desktop application source is missing: %s\n' "$source" >&2
        exit 1
    fi
done

# Keep reviewed sources canonical; stage them into live-build's chroot overlay.
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_welcome.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_welcome.py"
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_file_browser.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_file_browser.py"
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_task_manager.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_task_manager.py"
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_compatibility.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_compatibility.py"
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_compatibility_lab.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_compatibility_lab.py"
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_anticheat_catalog.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_anticheat_catalog.py"
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_known_app_profiles.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_known_app_profiles.py"
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_anticheat_readiness.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_anticheat_readiness.py"
install -D -m 0755 \
    "$ROOT_DIR/scripts/nexaos_anticheat_registry.py" \
    "$BUILD_DIR/config/includes.chroot/usr/bin/nexaos-anticheat-inspect"
install -D -m 0644 \
    "$ROOT_DIR/data/anti-cheat/vendor-registry.json" \
    "$BUILD_DIR/config/includes.chroot/usr/share/nexaos/anti-cheat-vendors.json"
install -D -m 0644 \
    "$ROOT_DIR/data/anti-cheat/are-we-anti-cheat-yet.json" \
    "$BUILD_DIR/config/includes.chroot/usr/share/nexaos/anti-cheat-games.json"
install -D -m 0644 \
    "$ROOT_DIR/data/anti-cheat/ARE-WE-ANTI-CHEAT-YET-MIT-LICENSE.txt" \
    "$BUILD_DIR/config/includes.chroot/usr/share/doc/nexaos/ARE-WE-ANTI-CHEAT-YET-MIT-LICENSE.txt"
install -D -m 0755 \
    "$ROOT_DIR/scripts/run-wine-compatibility-fixtures.sh" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos-compatibility-test-runner"
if [[ -e "$COMPAT_FIXTURES_DEST" || -L "$COMPAT_FIXTURES_DEST" ]]; then
    printf "Refusing to overwrite an existing compatibility fixture staging directory.\n" >&2
    exit 1
fi
install -d -m 0755 "$COMPAT_FIXTURES_DEST"
COMPAT_FIXTURES_STAGED=1
bash "$ROOT_DIR/scripts/build-wine-compatibility-fixtures.sh" "$COMPAT_FIXTURES_DEST"
if [[ -L "$WINE_MONO_DIRECTORY" || -e "$WINE_MONO_MSI" || -L "$WINE_MONO_MSI" ]]; then
    printf 'Refusing to overwrite an existing Wine Mono staging path.\n' >&2
    exit 1
fi
install -d -m 0755 "$WINE_MONO_DIRECTORY"
WINE_MONO_STAGED=1
bash "$ROOT_DIR/scripts/fetch-wine-mono-runtime.sh" "$WINE_MONO_DIRECTORY"
sudo chown root:root -- "$WINE_MONO_MSI"
sudo chmod 0644 -- "$WINE_MONO_MSI"
if [[ -e "$VKD3D_PROTON_DIRECTORY" || -L "$VKD3D_PROTON_DIRECTORY" ]]; then
    printf "Refusing to overwrite an existing VKD3D-Proton staging directory.\n" >&2
    exit 1
fi
install -d -m 0755 "$VKD3D_PROTON_DIRECTORY"
VKD3D_PROTON_STAGED=1
bash "$ROOT_DIR/scripts/fetch-vkd3d-proton-runtime.sh" "$VKD3D_PROTON_DIRECTORY"
sudo chown -R root:root -- "$VKD3D_PROTON_RUNTIME"
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_prefix_manager.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_prefix_manager.py"
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_compat_runtime.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_compat_runtime.py"
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_runtime_manager.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_runtime_manager.py"
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_app_inspector.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_app_inspector.py"
RUNTIME_FETCHERS_DEST="$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/runtime-fetchers"
install -D -m 0644 \
    "$ROOT_DIR/scripts/fetch-wine-mono-runtime.sh" \
    "$RUNTIME_FETCHERS_DEST/fetch-wine-mono-runtime.sh"
install -D -m 0644 \
    "$ROOT_DIR/scripts/fetch-vkd3d-proton-runtime.sh" \
    "$RUNTIME_FETCHERS_DEST/fetch-vkd3d-proton-runtime.sh"
install -D -m 0644 \
    "$ROOT_DIR/scripts/fetch-umu-runtime.sh" \
    "$RUNTIME_FETCHERS_DEST/fetch-umu-runtime.sh"
install -D -m 0755 \
    "$ROOT_DIR/scripts/nexaos-runtime-repair.sh" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos-runtime-repair"
sudo chown root:root \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos-runtime-repair"
sudo chown -R root:root -- "$RUNTIME_FETCHERS_DEST"
sudo chmod 0644 \
    "$RUNTIME_FETCHERS_DEST/fetch-wine-mono-runtime.sh" \
    "$RUNTIME_FETCHERS_DEST/fetch-vkd3d-proton-runtime.sh" \
    "$RUNTIME_FETCHERS_DEST/fetch-umu-runtime.sh"
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_compat_launchers.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_compat_launchers.py"
install -D -m 0644 \
    "$ROOT_DIR/desktop/nexaos-welcome/nexaos_windows_apps.py" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexaos_windows_apps.py"

# UMU is not in Debian 13 main; stage its pinned upstream Debian 13 package.
# live-build installs local .deb files from config/packages.chroot.
if [[ -e "$UMU_PACKAGE_DEST" || -L "$UMU_PACKAGE_DEST" ]]; then
    printf "Refusing to overwrite an existing UMU package staging file.\n" >&2
    exit 1
fi
if [[ ! -d "$UMU_PACKAGE_DIRECTORY" ]]; then
    UMU_PACKAGE_DIRECTORY_STAGED=1
fi
install -d -m 0755 "$UMU_PACKAGE_DIRECTORY"
UMU_PACKAGE_STAGED=1
bash "$ROOT_DIR/scripts/fetch-umu-runtime.sh" "$UMU_PACKAGE_DIRECTORY"
sudo chown root:root -- "$UMU_PACKAGE_DEST"
sudo chmod 0644 -- "$UMU_PACKAGE_DEST"
# Build the NexaCompat policy CLI and the existing preview-only desktop controller.
(
    cd "$ROOT_DIR"
    cargo build --locked --release -p nexa-compat --bin nexa-compat
    cargo build --locked --release -p nexa-inspect --bin nexa-inspect
    cargo build --locked --release -p nexa-desktop-shell --bin nexa-desktop-controller
)
install -D -m 0755 \
    "$ROOT_DIR/target/release/nexa-compat" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexa-compat"
install -D -m 0755 \
    "$ROOT_DIR/target/release/nexa-inspect" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexa-inspect"
install -D -m 0755 \
    "$ROOT_DIR/target/release/nexa-desktop-controller" \
    "$BUILD_DIR/config/includes.chroot/usr/lib/nexaos/nexa-desktop-controller"
mkdir -p "$ARTIFACT_DIR"
cd "$BUILD_DIR"

# Clear generated live-build stages but retain the reviewed source config.
sudo lb clean --purge

sudo lb config \
    --ignore-system-defaults \
    --mode debian \
    --distribution trixie \
    --architecture amd64 \
    --archive-areas "main contrib non-free non-free-firmware" \
    --binary-image iso-hybrid \
    --debian-installer none \
    --apt-recommends false \
    --firmware-chroot true \
    --firmware-binary true \
    --system live \
    --iso-application "NexaOS Preview" \
    --iso-publisher "NexaOS Project" \
    --iso-volume NEXAOS_PREVIEW \
    --bootappend-live "boot=live components" \
    --source false

if [[ "${NEXAOS_SESSION_SMOKE:-0}" == "1" ]]; then
    if [[ -e "$SESSION_SMOKE_SCRIPT_DEST" || -e "$SESSION_SMOKE_LAUNCHER_DEST" || -e "$SESSION_SMOKE_ENTRY_DEST" || -e "$SESSION_SMOKE_DIAG_SCRIPT_DEST" || -e "$SESSION_SMOKE_DIAG_SERVICE_DEST" || -e "$SESSION_SMOKE_DIAG_WANTS_DEST" || -e "$SESSION_SMOKE_UDEV_RULE_DEST" ]]; then
        printf 'Refusing to overwrite an existing CI session-smoke overlay.\n' >&2
        exit 1
    fi
    install -D -m 0644 \
        "$ROOT_DIR/desktop/session-smoke/nexaos-session-smoke.py" \
        "$SESSION_SMOKE_SCRIPT_DEST"
    SESSION_SMOKE_SCRIPT_STAGED=1
    install -D -m 0755 \
        "$ROOT_DIR/desktop/session-smoke/nexaos-session-smoke-launcher.sh" \
        "$SESSION_SMOKE_LAUNCHER_DEST"
    SESSION_SMOKE_LAUNCHER_STAGED=1
    install -D -m 0644 \
        "$ROOT_DIR/desktop/session-smoke/nexaos-session-smoke.desktop" \
        "$SESSION_SMOKE_ENTRY_DEST"
    SESSION_SMOKE_ENTRY_STAGED=1
    install -D -m 0755 \
        "$ROOT_DIR/desktop/session-smoke/nexaos-session-smoke-system-diagnostic.sh" \
        "$SESSION_SMOKE_DIAG_SCRIPT_DEST"
    SESSION_SMOKE_DIAG_SCRIPT_STAGED=1
    install -D -m 0644 \
        "$ROOT_DIR/desktop/session-smoke/nexaos-session-smoke-system-diagnostic.service" \
        "$SESSION_SMOKE_DIAG_SERVICE_DEST"
    SESSION_SMOKE_DIAG_SERVICE_STAGED=1
    install -D -m 0644 /dev/null "$SESSION_SMOKE_DIAG_WANTS_DEST"
    ln -sf ../nexaos-session-smoke-diagnostic.service "$SESSION_SMOKE_DIAG_WANTS_DEST"
    SESSION_SMOKE_DIAG_WANTS_STAGED=1
    install -D -m 0644 \
        "$ROOT_DIR/desktop/session-smoke/99-nexaos-session-smoke.rules" \
        "$SESSION_SMOKE_UDEV_RULE_DEST"
    SESSION_SMOKE_UDEV_RULE_STAGED=1
fi

sudo lb build

ISO_PATH="$(find "$BUILD_DIR" -maxdepth 2 -type f -name 'nexaos-preview-*.iso' -print -quit)"
if [[ -z "$ISO_PATH" ]]; then
    ISO_PATH="$(find "$BUILD_DIR" -maxdepth 2 -type f -name '*.iso' -print -quit)"
fi

if [[ -z "$ISO_PATH" || ! -s "$ISO_PATH" ]]; then
    printf 'live-build completed without producing a non-empty ISO.\n' >&2
    exit 1
fi

OUTPUT_ISO="$ARTIFACT_DIR/nexaos-preview-amd64.iso"
cp -- "$ISO_PATH" "$OUTPUT_ISO"
(
    cd "$ARTIFACT_DIR"
    sha256sum "$(basename "$OUTPUT_ISO")" > "$(basename "$OUTPUT_ISO").sha256"
)

printf '\nBuilt preview image:\n%s\n' "$OUTPUT_ISO"
du -h "$OUTPUT_ISO"
cat "$OUTPUT_ISO.sha256"
