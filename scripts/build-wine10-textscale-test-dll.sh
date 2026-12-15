#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "$#" -ne 2 ]]; then
  echo "Usage: $0 <extracted-debian-wine-source-dir> <output-dir>" >&2
  exit 2
fi
SOURCE_DIR="$(realpath "$1")"
OUTPUT_DIR="$(realpath -m "$2")"
SOURCE_FILE="$SOURCE_DIR/dlls/windows.ui/uisettings.c"

[[ -f "$SOURCE_FILE" ]] || { echo "Wine windows.ui/uisettings.c missing" >&2; exit 2; }
[[ -f "$SOURCE_DIR/debian/changelog" ]] || { echo "Expected Debian Wine source package, not a generic Wine tree" >&2; exit 2; }
VERSION="$(dpkg-parsechangelog -l"$SOURCE_DIR/debian/changelog" -SVersion)"
[[ "$VERSION" == "10.0~repack-6" ]] || { echo "Expected Debian Wine 10.0~repack-6 source; found $VERSION" >&2; exit 2; }
mkdir -p "$OUTPUT_DIR"

python3 - "$SOURCE_FILE" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1])
s=p.read_text()
old='''static HRESULT WINAPI uisettings2_get_TextScaleFactor( IUISettings2 *iface, DOUBLE *value )
{
    FIXME( "iface %p, value %p stub!\\n", iface, value );
    return E_NOTIMPL;
}'''
new='''static HRESULT WINAPI uisettings2_get_TextScaleFactor( IUISettings2 *iface, DOUBLE *value )
{
    FIXME( "uisettings2_get_TextScaleFactor NEXAOS TEST-ONLY getter probe iface %p, value %p\\n", iface, value );
    if (!value) return E_POINTER;
    *value = 1.0;
    TRACE( "NEXAOS_TEST_ONLY_TEXT_SCALE_FACTOR=1.0 caller=%p\\n", __builtin_return_address(0) );
    return S_OK;
}'''
count=s.count(old)
if count != 1:
    raise SystemExit(f"Expected exactly one Wine 10 TextScaleFactor stub; found {count}")
p.write_text(s.replace(old,new,1))
PY

printf 'SOURCE_VERSION=%s\n' "$VERSION" > "$OUTPUT_DIR/build.txt"
printf 'SOURCE_FILE_SHA256=%s\n' "$(sha256sum "$SOURCE_FILE" | awk '{print $1}')" >> "$OUTPUT_DIR/build.txt"

# Debian's matching wine64-tools package provides these version-matched generators.
for tool in winebuild widl wmc wrc winegcc wineg++; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    candidate="/usr/bin/${tool}-stable"
    [[ -x "$candidate" ]] || { echo "Missing Wine build tool: $tool" >&2; exit 2; }
    ln -sf "$candidate" "/usr/local/bin/$tool"
  fi
done

cd "$SOURCE_DIR"

# Debian's Wine source package ships configure.ac rather than a generated
# configure script. Match Debian's packaging setup: provide config.sub/guess
# and generate configure from this exact source tree with Autoconf.
for helper in config.sub config.guess; do
  system_helper="/usr/share/misc/$helper"
  [[ -s "$system_helper" ]] || { echo "Missing Autoconf helper: $system_helper (install autotools-dev)" >&2; exit 2; }
  ln -sfn "$system_helper" "$SOURCE_DIR/tools/$helper"
done
autoheader --warnings=all > "$OUTPUT_DIR/autoheader.log" 2>&1
[[ -s "$SOURCE_DIR/include/config.h.in" ]] || {
  echo "Autoheader did not generate include/config.h.in" >&2
  tail -n 80 "$OUTPUT_DIR/autoheader.log" >&2 || true
  exit 1
}
autoconf --warnings=all > "$OUTPUT_DIR/autoconf.log" 2>&1
[[ -s "$SOURCE_DIR/configure" && -x "$SOURCE_DIR/configure" ]] || {
  echo "Autoconf did not generate an executable Wine configure script" >&2
  tail -n 80 "$OUTPUT_DIR/autoconf.log" >&2 || true
  exit 1
}
echo "AUTOCONF_VERSION=$(autoconf --version | head -n 1)" >> "$OUTPUT_DIR/build.txt"

# Debian's Wine 10 rules generate the server protocol header before configure;
# config.status invokes makedep, which needs include/wine/server_protocol.h.
./tools/make_requests > "$OUTPUT_DIR/server-requests.log" 2>&1
[[ -s "$SOURCE_DIR/include/wine/server_protocol.h" ]] || {
  echo "tools/make_requests did not generate include/wine/server_protocol.h" >&2
  tail -n 80 "$OUTPUT_DIR/server-requests.log" >&2 || true
  exit 1
}

# Match Debian wine 10.0~repack-6's generated-source prerequisites before
# configure: Unicode tables, Wine specs, DirectSound FIR coefficients, and
# OpenGL headers. These are test-build inputs, not NexaOS runtime changes.
./tools/make_unicode > "$OUTPUT_DIR/unicode-generation.log" 2>&1
./tools/make_specfiles > "$OUTPUT_DIR/specfile-generation.log" 2>&1
(
  cd "$SOURCE_DIR/dlls/dsound"
  ./make_fir
) > "$OUTPUT_DIR/directsound-generation.log" 2>&1

# Debian's patched make_opengl reads the packaged Khronos XML registries and
# emits include/wine/wgl.h, which Wine's makedep requires.
OPENGL_REGISTRY="/usr/share/khronos-api"
for registry in gl.xml wgl.xml; do
  [[ -s "$OPENGL_REGISTRY/$registry" ]] || {
    echo "Missing Khronos OpenGL registry input: $OPENGL_REGISTRY/$registry (khronos-api)" >&2
    exit 2
  }
done
perl -MXML::LibXML -e 'exit 0'
(
  cd "$SOURCE_DIR/dlls/opengl32"
  ./make_opengl
) > "$OUTPUT_DIR/opengl-generation.log" 2>&1
[[ -s "$SOURCE_DIR/include/wine/wgl.h" ]] || {
  echo "dlls/opengl32/make_opengl did not generate include/wine/wgl.h" >&2
  tail -n 80 "$OUTPUT_DIR/opengl-generation.log" >&2 || true
  exit 1
}

# Debian's Wine 10 rules generate the Vulkan headers before configure.
VULKAN_REGISTRY="/usr/share/vulkan/registry"
for registry in vk.xml video.xml; do
  [[ -s "$VULKAN_REGISTRY/$registry" ]] || {
    echo "Missing Vulkan registry input: $VULKAN_REGISTRY/$registry (libvulkan-dev)" >&2
    exit 2
  }
done
(
  cd "$SOURCE_DIR/dlls/winevulkan"
  ./make_vulkan -x "$VULKAN_REGISTRY/vk.xml" -X "$VULKAN_REGISTRY/video.xml"
) > "$OUTPUT_DIR/vulkan-generation.log" 2>&1
[[ -s "$SOURCE_DIR/include/wine/vulkan.h" ]] || {
  echo "dlls/winevulkan/make_vulkan did not generate include/wine/vulkan.h" >&2
  tail -n 80 "$OUTPUT_DIR/vulkan-generation.log" >&2 || true
  exit 1
}

# Debian's Wine source package patches resource Makefiles to reference shared
# SVG assets, then creates these symlinks before configure. Mirror that exact
# build preparation so makedep sees the same resource tree as Debian's build.
while IFS='|' read -r destination target; do
  [[ -n "$destination" ]] || continue
  link_path="$SOURCE_DIR/$destination"
  target_path="$(dirname "$link_path")/$target"
  [[ -s "$target_path" ]] || {
    echo "Missing Wine SVG resource for $destination: $target_path" >&2
    exit 2
  }
  mkdir -p "$(dirname "$link_path")"
  ln -sfn "$target" "$link_path"
  [[ -s "$link_path" ]] || {
    echo "Wine SVG resource symlink did not resolve: $destination -> $target" >&2
    exit 1
  }
  printf '%s -> %s\n' "$destination" "$target"
done > "$OUTPUT_DIR/resource-symlinks.log" <<'LINKS'
dlls/display.drv16/oic_hand.svg|../../dlls/user32/resources/oic_hand.svg
dlls/comctl32/idi_tt_info_md.svg|../../dlls/user32/resources/oic_note.svg
dlls/comctl32/idi_tt_info_sm.svg|../../dlls/user32/resources/oic_note.svg
dlls/comctl32/idi_tt_warn_md.svg|../../dlls/user32/resources/oic_bang.svg
dlls/comctl32/idi_tt_warn_sm.svg|../../dlls/user32/resources/oic_bang.svg
dlls/comctl32/idi_tt_error_md.svg|../../dlls/user32/resources/oic_hand.svg
dlls/comctl32/idi_tt_error_sm.svg|../../dlls/user32/resources/oic_hand.svg
dlls/comctl32/idi_dragarrow.svg|../../dlls/shell32/resources/move.svg
programs/regedit/bin.svg|../../dlls/shell32/resources/image.svg
programs/regedit/folder.svg|../../dlls/shell32/resources/folder.svg
programs/regedit/string.svg|../../dlls/shell32/resources/document.svg
programs/regedit/computer.svg|../../dlls/shell32/resources/mycomputer.svg
programs/regedit/folderopen.svg|../../dlls/shell32/resources/folder_open.svg
programs/taskmgr/window.svg|../../dlls/shell32/resources/window.svg
programs/taskmgr/windowsm.svg|../../dlls/shell32/resources/window.svg
dlls/comdlg32/hdisk.svg|../../dlls/shell32/resources/drive.svg
dlls/comdlg32/folder.svg|../../dlls/shell32/resources/folder.svg
dlls/comdlg32/network.svg|../../dlls/shell32/resources/network.svg
dlls/comdlg32/folder2.svg|../../dlls/shell32/resources/folder_open.svg
dlls/comdlg32/floppy.svg|../../dlls/shell32/resources/disk_drive.svg
dlls/comdlg32/cdrom.svg|../../dlls/shell32/resources/optical_drive.svg
LINKS

test "$(wc -l < "$OUTPUT_DIR/resource-symlinks.log")" -eq 21

./configure --enable-archs=x86_64 --without-x --without-wayland --without-alsa \
  --without-cups --without-dbus --without-fontconfig --without-freetype \
  --without-gnutls --without-vulkan > "$OUTPUT_DIR/configure.log" 2>&1
make depend > "$OUTPUT_DIR/dependency-generation.log" 2>&1
make -C dlls/windows.ui -j2 > "$OUTPUT_DIR/module-build.log" 2>&1

PATCHED_DLL="$(find "$SOURCE_DIR/dlls/windows.ui" -type f -path '*/x86_64-windows/windows.ui.dll' -print -quit)"
if [[ -z "$PATCHED_DLL" ]]; then
  PATCHED_DLL="$(find "$SOURCE_DIR/dlls/windows.ui" -type f -name windows.ui.dll -print -quit)"
fi
[[ -n "$PATCHED_DLL" && -s "$PATCHED_DLL" ]] || {
  echo "Built PE windows.ui.dll was not found" >&2
  find "$SOURCE_DIR/dlls/windows.ui" -maxdepth 4 -type f -print >&2 || true
  exit 1
}
file "$PATCHED_DLL" | tee "$OUTPUT_DIR/patched-dll-file.txt"
grep -q 'PE32+' "$OUTPUT_DIR/patched-dll-file.txt" || { echo "Test module is not a 64-bit PE DLL" >&2; exit 1; }
cp -- "$PATCHED_DLL" "$OUTPUT_DIR/windows.ui.dll"
printf 'PATCHED_DLL_SHA256=%s\n' "$(sha256sum "$OUTPUT_DIR/windows.ui.dll" | awk '{print $1}')" >> "$OUTPUT_DIR/build.txt"
printf 'PATCHED_DLL_SOURCE=%s\n' "$PATCHED_DLL" >> "$OUTPUT_DIR/build.txt"
printf 'NEXAOS_TEST_ONLY_TEXT_SCALE_FACTOR=1.0\n' >> "$OUTPUT_DIR/build.txt"
echo "BUILT_TEST_ONLY_WINDOWS_UI_DLL=$OUTPUT_DIR/windows.ui.dll"
