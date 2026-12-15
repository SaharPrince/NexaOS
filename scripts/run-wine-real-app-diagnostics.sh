#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

MODE="$1"
case "$MODE" in --baseline|--compare) ;; *) echo "Use --baseline or --compare" >&2; exit 2 ;; esac
: "${NEXAOS_DIAGNOSTIC_DIR:?}"
: "${NEXAOS_DIAGNOSTIC_INPUT_DIR:?}"
: "${NEXAOS_WINDOW_HELPER:?}"
: "${NEXAOS_COM_PROBE_X86:?}"
: "${NEXAOS_COM_PROBE_X64:?}"
OUT="$NEXAOS_DIAGNOSTIC_DIR"
INPUT="$NEXAOS_DIAGNOSTIC_INPUT_DIR"
HELPER="$NEXAOS_WINDOW_HELPER"
COM_PROBE="$NEXAOS_COM_PROBE_X86"
COM_PROBE_X64="$NEXAOS_COM_PROBE_X64"
WORK="$(mktemp -d /tmp/nexaos-diag.XXXXXX)"
PREFIX_LIST=""
NEW_PREFIX=""
mkdir -p "$OUT"; chmod 0700 "$WORK"
cleanup() {
  for p in $PREFIX_LIST; do WINEPREFIX="$p" timeout 10s wineserver -k >/dev/null 2>&1 || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT
for c in wine wineboot winecfg wineserver timeout msiinfo unzip ps find; do command -v "$c" >/dev/null || { echo "Missing $c" >&2; exit 2; }; done
[[ -x "$HELPER" && ! -L "$HELPER" ]] || { echo "Invalid window helper" >&2; exit 2; }
[[ -s "$COM_PROBE" && ! -L "$COM_PROBE" ]] || { echo "Invalid x86 COM probe" >&2; exit 2; }
[[ -s "$COM_PROBE_X64" && ! -L "$COM_PROBE_X64" ]] || { echo "Invalid x64 COM probe" >&2; exit 2; }

{
  echo "mode=$MODE"
  date -u
  wine --version
  . /etc/os-release
  echo "os=$PRETTY_NAME"
  dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' wine wine64 wine32:i386 2>/dev/null || true
} > "$OUT/environment.txt"

new_prefix() {
  local name="$1" p="$WORK/prefix-$1"
  mkdir -m 0700 -p "$p"
  PREFIX_LIST="$PREFIX_LIST $p"
  WINEPREFIX="$p" WINEARCH=win64 WINEDEBUG=-all timeout 90s wineboot --init > "$OUT/$name-prefix.log" 2>&1
  WINEPREFIX="$p" WINEARCH=win64 WINEDEBUG=-all timeout 45s winecfg -v win10 >> "$OUT/$name-prefix.log" 2>&1
  NEW_PREFIX="$p"
}
stop_prefix() { WINEPREFIX="$1" timeout 15s wineserver -k >/dev/null 2>&1 || true; }
limit_log() {
  local f="$1" bytes tmp
  [[ -f "$f" ]] || return 0
  bytes="$(stat -c '%s' "$f" 2>/dev/null || echo 0)"
  (( bytes > 20971520 )) || return 0
  tmp="$(mktemp "$f.trim.XXXXXX")"
  {
    head -c 16777216 "$f"
    printf '\n--- LOG TRUNCATED: retained first 16 MiB and last 4 MiB of %s bytes ---\n' "$bytes"
    tail -c 4194304 "$f"
  } > "$tmp"
  mv -- "$tmp" "$f"
}

sample_processes() {
  local pid="$1" log="$2" windows="$3"
  local properties="${windows%.log}-properties.log" sample=0 tree xid
  while kill -0 "$pid" 2>/dev/null; do
    { date -u; ps -u "$(id -un)" -o pid,ppid,stat,etime,args --forest || true; } >> "$log"
    if command -v xwininfo >/dev/null 2>&1; then
      tree="$(xwininfo -root -tree 2>&1 || true)"
      { date -u; printf '%s\n' "$tree"; } >> "$windows"
      # A root-tree title is not proof that an X11 window is mapped. Capture
      # map state and identifying properties for each Electron/VS Code XID.
      if (( sample % 4 == 0 )) && command -v xprop >/dev/null 2>&1; then
        {
          date -u
          mapfile -t code_xids < <(
            printf '%s\n' "$tree" |
              awk 'tolower($0) ~ /\("code[.]exe" "code[.]exe"\)/ { print $1 }' |
              grep -E '^0x[[:xdigit:]]+
run_capture() {
  local log="$1" process_log="$2" window_log="$3"
  shift 3
  mkdir -p "$(dirname "$log")"; : > "$process_log"; : > "$window_log"
  "$@" > "$log" 2>&1 &
  local pid=$! sampler status=0
  sample_processes "$pid" "$process_log" "$window_log" & sampler=$!
  set +e; wait "$pid"; status=$?; set -e
  kill "$sampler" 2>/dev/null || true; wait "$sampler" 2>/dev/null || true
  limit_log "$log"; limit_log "$process_log"; limit_log "$window_log"
  limit_log "${window_log%.log}-properties.log"
  echo "COMMAND_EXIT_STATUS=$status" >> "$log"
  echo "$status"
}
run_com_probe_one() {
  local prefix="$1" label="$2" arch="$3" probe="$4"
  run_capture "$OUT/$label-com-registry-probe-$arch.log" \
    "$OUT/$label-com-registry-probe-$arch-process-tree.log" \
    "$OUT/$label-com-registry-probe-$arch-windows.log" \
    env WINEPREFIX="$prefix" WINEARCH=win64 WINEDEBUG=+ole,+reg \
      timeout --signal=TERM --kill-after=5s 90s wine "$probe" \
      > "$OUT/$label-com-registry-probe-$arch-status.txt"
}
run_com_probe() {
  local prefix="$1" label="$2"
  run_com_probe_one "$prefix" "$label" x86 "$COM_PROBE"
  run_com_probe_one "$prefix" "$label" x64 "$COM_PROBE_X64"
  stop_prefix "$prefix"
}
snapshot() {
  local p="$1" name="$2" dest="$OUT/$2" rel f
  mkdir -p "$dest/hives"; : > "$dest/files.txt"
  for rel in 'drive_c/Program Files' 'drive_c/Program Files (x86)' 'drive_c/users' 'drive_c/windows/Temp'; do
    [[ -d "$p/$rel" ]] || continue
    find "$p/$rel" -type f -printf '%P\t%s\t%TY-%Tm-%TdT%TH:%TM:%TS\n' 2>/dev/null | sed "s#^#$rel/#" >> "$dest/files.txt" || true
  done
  sort -o "$dest/files.txt" "$dest/files.txt"
  for f in system.reg user.reg userdef.reg; do [[ -f "$p/$f" ]] && cp "$p/$f" "$dest/hives/$f" || true; done
}
find_chrome_logs() {
  local p="$1" dest="$2" f n=0 pattern
  mkdir -p "$dest"
  # Separate filename searches avoid shell-escaping problems with grouped find expressions.
  for pattern in chrome_installer.log '*omaha*.log' '*googleupdate*.log' updater.log updater_history.jsonl; do
    while IFS= read -r -d '' f; do
      n=$((n+1))
      printf '%s\n' "${f#"$p"/}" >> "$dest/paths.txt"
      cp -- "$f" "$dest/$(basename "$f").$n"
    done < <(find "$p/drive_c" -type f -iname "$pattern" -print0 2>/dev/null)
  done
  if [[ "$n" -gt 0 ]]; then
    printf 'COPIED_GOOGLE_UPDATER_LOG_COUNT=%s\n' "$n" > "$dest/CAPTURE_SUMMARY.txt"
  else
    echo "No Chrome/Omaha/GoogleUpdater logs found." > "$dest/NONE_FOUND.txt"
  fi
}
vscode_root() {
  local archive="$INPUT/vscode-win32-x64-stable.zip" dest="$WORK/vscode" code
  [[ -s "$archive" ]] || { echo "Missing VS Code archive" >&2; return 1; }
  [[ "$(sha256sum "$archive" | awk '{print $1}')" == "8c9d11299e55e46248c344542a9aa0b4943297ff06665fed4c3033b1c6e30f01" ]] || {
    echo "VS Code archive hash changed from verified baseline" >&2; return 1; }
  unzip -tqq "$archive"
  unzip -Z1 "$archive" | awk 'BEGIN{o=1} /^\// || /^[A-Za-z]:/ {o=0} {p=$0;gsub(/\\\\/,"/",p);if(p~/(^|\/)\.\.(\/|$)/)o=0} END{if(!o)exit 1}'
  mkdir -p "$dest"; unzip -q "$archive" -d "$dest"
  code="$(find "$dest" -type f -iname Code.exe -print -quit)"
  [[ -n "$code" && -s "$code" ]] || { echo "Code.exe missing" >&2; return 1; }
  [[ "$(sha256sum "$code" | awk '{print $1}')" == "5e7b5ef5514e5cbfe6011e374bc897f5f9afa7a6f4f05fadad9fc74036fc07f1" ]] || {
    echo "Code.exe hash changed from Authenticode-verified baseline" >&2; return 1; }
  dirname "$code"
}
record_vscode_version() {
  local root="$1"
  python3 - "$root" > "$OUT/vscode-version-metadata.txt" <<'PY'
import json, pathlib, sys
root=pathlib.Path(sys.argv[1])
for rel in ("resources/app/package.json","resources/app/product.json"):
 p=root/rel
 print("["+rel+"]")
 if not p.is_file(): print("MISSING"); continue
 try: d=json.loads(p.read_text(encoding="utf-8"))
 except Exception as e: print("JSON_ERROR",e); continue
 for k in ("name","version","commit","date","quality","electronVersion"):
  if k in d: print(k+"="+str(d[k]))
try: import pefile
except Exception as e: print("PEFILE_UNAVAILABLE",e); raise SystemExit(0)
pe=pefile.PE(str(root/"Code.exe"))
for fi in pe.FileInfo or []:
 for ent in fi:
  if getattr(ent,"Key",b"")==b"StringFileInfo":
   for table in getattr(ent,"StringTable",[]):
    for k,v in table.entries.items(): print(k.decode(errors="replace")+"="+v.decode(errors="replace"))
pe.close()
PY
  echo "ARCHIVE_SHA256=$(sha256sum "$INPUT/vscode-win32-x64-stable.zip" | awk '{print $1}')" >> "$OUT/vscode-version-metadata.txt"
  echo "CODE_EXE_SHA256=$(sha256sum "$root/Code.exe" | awk '{print $1}')" >> "$OUT/vscode-version-metadata.txt"
}
record_vscode_callsite() {
  local label="$1" p="$2" root="$p/drive_c/NexaOSCompat"
  local exe load_line load_base caller_va="0000000141B0A8FC"
  local metadata="$OUT/$label/callsite-metadata.txt"
  local disassembly="$OUT/$label/callsite-disassembly.txt"
  exe="$(find "$root/real-apps" -type f -iname Code.exe -print -quit 2>/dev/null || true)"
  if [[ -z "$exe" || ! -s "$exe" ]]; then
    printf 'CALLSITE_STATUS=SKIPPED_CODE_EXE_NOT_FOUND\n' > "$metadata"
    return 0
  fi
  if [[ "$(sha256sum "$exe" | awk '{print $1}')" != "5e7b5ef5514e5cbfe6011e374bc897f5f9afa7a6f4f05fadad9fc74036fc07f1" ]]; then
    printf 'CALLSITE_STATUS=SKIPPED_UNEXPECTED_CODE_EXE_HASH\n' > "$metadata"
    sha256sum "$exe" >> "$metadata"
    return 0
  fi
  load_line="$(grep -Ei 'Loaded L".*Code[.]exe" at [[:xdigit:]]+:' "$OUT/$label/gui-output.log" | tail -n 1 || true)"
  load_base="$(printf '%s\n' "$load_line" | sed -nE 's/.* at ([[:xdigit:]]+):.*/\1/p')"
  if [[ -z "$load_base" ]]; then
    {
      echo 'CALLSITE_STATUS=RUNTIME_MODULE_BASE_NOT_FOUND'
      echo "CALLER_VA=$caller_va"
      echo 'WINEDEBUG_EXPECTED=+loaddll'
    } > "$metadata"
    return 0
  fi
  {
    echo "CALLER_VA=$caller_va"
    echo "RUNTIME_CODE_EXE_BASE=0x$load_base"
    echo "LOADER_RECORD=$load_line"
    python3 - "$exe" "$caller_va" "$load_base" <<'PY'
import hashlib, pathlib, sys
try:
    import pefile
except Exception as exc:
    print("PEFILE_STATUS=UNAVAILABLE", repr(exc))
    raise SystemExit(0)
image = pathlib.Path(sys.argv[1])
va = int(sys.argv[2], 16)
runtime_base = int(sys.argv[3], 16)
pe = pefile.PE(str(image), fast_load=True)
preferred_base = int(pe.OPTIONAL_HEADER.ImageBase)
rva = va - runtime_base
print(f"CODE_EXE_SHA256={hashlib.sha256(image.read_bytes()).hexdigest()}")
print(f"PE_IMAGE_BASE=0x{preferred_base:x}")
print(f"PE_RUNTIME_BASE=0x{runtime_base:x}")
print(f"CALLER_RVA=0x{rva:x}")
if rva < 0 or rva >= int(pe.OPTIONAL_HEADER.SizeOfImage):
    print("CALLSITE_STATUS=RVA_OUTSIDE_CODE_EXE_IMAGE")
    raise SystemExit(0)
offset = pe.get_offset_from_rva(rva)
print(f"CALLER_FILE_OFFSET=0x{offset:x}")
for section in pe.sections:
    start = int(section.VirtualAddress)
    end = start + max(int(section.Misc_VirtualSize), int(section.SizeOfRawData))
    if start <= rva < end:
        print(f"CALLER_SECTION={section.Name.rstrip(bytes([0])).decode(errors='replace')}")
        break
print(f"DISASSEMBLY_START=0x{max(preferred_base, preferred_base + rva - 96):x}")
print(f"DISASSEMBLY_END=0x{preferred_base + rva + 64:x}")
pe.close()
PY
  } > "$metadata"
  local rva preferred start stop objdump_bin
  rva="$(sed -nE 's/^CALLER_RVA=0x([[:xdigit:]]+)$/\1/p' "$metadata" | tail -n 1)"
  preferred="$(sed -nE 's/^PE_IMAGE_BASE=0x([[:xdigit:]]+)$/\1/p' "$metadata" | tail -n 1)"
  if [[ -z "$rva" || -z "$preferred" ]]; then
    echo 'DISASSEMBLY_STATUS=SKIPPED_METADATA_INCOMPLETE' > "$disassembly"
    return 0
  fi
  objdump_bin="$(command -v x86_64-w64-mingw32-objdump || command -v objdump || true)"
  if [[ -z "$objdump_bin" ]]; then
    echo 'DISASSEMBLY_STATUS=SKIPPED_OBJDUMP_UNAVAILABLE' > "$disassembly"
    return 0
  fi
  start="$(printf '0x%x' "$((16#$preferred + 16#$rva - 96))")"
  stop="$(printf '0x%x' "$((16#$preferred + 16#$rva + 64))")"
  if "$objdump_bin" -d -M intel --start-address="$start" --stop-address="$stop" "$exe" > "$disassembly" 2>&1; then
    echo "DISASSEMBLY_STATUS=CAPTURED" >> "$metadata"
  else
    echo "DISASSEMBLY_STATUS=OBJDUMP_FAILED" >> "$metadata"
  fi
}
copy_vscode() {
  local root="$1" p="$2" name="$3" dest
  dest="$p/drive_c/NexaOSCompat/real-apps/$name"
  mkdir -p "$dest"; cp -a "$root/." "$dest/"; echo "$dest"
}
make_minimal_electron() {
  local app="$1" candidate target_app="" candidate_asar=""
  # The archive's active VS Code app is nested in a versioned directory
  # (for example, <hash>/resources/app). Replace that app, not an unused
  # similarly named directory at the archive root.
  while IFS= read -r -d '' candidate; do
    if [[ -d "$candidate/out" && -s "$candidate/package.json" ]]; then
      target_app="$candidate"
      break
    fi
  done < <(find "$app" -type d -path '*/resources/app' -print0 2>/dev/null)
  if [[ -z "$target_app" ]]; then
    while IFS= read -r -d '' candidate_asar; do
      target_app="$(dirname "$candidate_asar")/app"
      break
    done < <(find "$app" -type f -path '*/resources/app.asar' -print0 2>/dev/null)
  fi
  if [[ -z "$target_app" ]]; then
    echo "Could not identify the active packaged Electron resources/app directory under $app" >&2
    return 1
  fi
  printf '%s\n' "$target_app" > "$OUT/electron-minimal-effective-app-path.txt"
  rm -rf -- "$target_app" "$(dirname "$target_app")/app.asar"
  mkdir -p "$target_app"
  cat > "$target_app/package.json" <<'JSON'
{"name":"nexaos-electron-window-probe","version":"1.0.0","main":"main.js"}
JSON
  cat > "$target_app/main.js" <<'JS'
const fs = require('fs');
const { app, BrowserWindow } = require('electron');
app.whenReady().then(() => {
  fs.writeFileSync('C:\\NexaOSCompat\\electron-minimal-main-ran.txt',
    'NEXAOS_MINIMAL_ELECTRON_MAIN_RAN');
  const win = new BrowserWindow({
    width: 800,
    height: 600,
    show: true,
    title: 'NEXAOS_MINIMAL_ELECTRON_WINDOW'
  });
  win.loadURL('data:text/html;charset=utf-8,' +
    encodeURIComponent('<!doctype html><title>NEXAOS_MINIMAL_ELECTRON_WINDOW</title>' +
      '<h1>NEXAOS_MINIMAL_ELECTRON_WINDOW</h1>'));
});
app.on('window-all-closed', () => app.quit());
JS
}
run_vscode_gui() {
  local label="$1" p="$2" winapp="$3" root args
  root="$p/drive_c/NexaOSCompat"
  mkdir -p "$root/vscode-profile" "$root/vscode-extensions"
  echo 'NexaCompat editor diagnostics: UTF-8 Greek pi and Japanese kana.' > "$root/vscode-smoke.txt"
  args='--disable-gpu --no-sandbox --disable-extensions --enable-logging=file --log-file=C:\NexaOSCompat\electron-debug.log --v=1 --user-data-dir=C:\NexaOSCompat\vscode-profile --extensions-dir=C:\NexaOSCompat\vscode-extensions --new-window'
  # The caller redirects status output before function execution; create the case directory first.
  mkdir -p "$OUT/$label"
  run_capture "$OUT/$label/gui-output.log" "$OUT/$label/process-tree.log" "$OUT/$label/x11-windows.log" \
    env WINEPREFIX="$p" WINEARCH=win64 WINEDEBUG=+process,+loaddll \
      timeout --signal=TERM --kill-after=5s 180s wine "$HELPER" "$winapp" \
      'C:\NexaOSCompat\vscode-smoke.txt' "$args" > "$OUT/$label/status.txt"
  if [[ -f "$root/electron-debug.log" && ! -L "$root/electron-debug.log" ]]; then
    cp "$root/electron-debug.log" "$OUT/$label/electron-debug.log"
    limit_log "$OUT/$label/electron-debug.log"
  else
    echo 'ELECTRON_LOG_NOT_CREATED' > "$OUT/$label/electron-log-status.txt"
  fi
  find "$root/vscode-profile" -maxdepth 4 -type f -printf '%P\t%s\n' 2>/dev/null | sort > "$OUT/$label/user-data-dir-files.txt" || true
  if [[ "$winapp" == *'\electron-minimal\Code.exe' ]]; then
    if [[ -s "$root/electron-minimal-main-ran.txt" && ! -L "$root/electron-minimal-main-ran.txt" ]]; then
      cp -- "$root/electron-minimal-main-ran.txt" "$OUT/$label/electron-minimal-main-ran.txt"
      printf 'MINIMAL_ELECTRON_MAIN_MARKER=present\n' > "$OUT/$label/minimal-electron-control.txt"
    else
      printf 'MINIMAL_ELECTRON_MAIN_MARKER=missing\n' > "$OUT/$label/minimal-electron-control.txt"
    fi
  fi
  if [[ -d "$root/vscode-profile" ]]; then
    while IFS= read -r -d '' crash_file; do
      rel="${crash_file#"$root"/}"
      mkdir -p "$OUT/$label/crash-files/$(dirname "$rel")"
      cp -- "$crash_file" "$OUT/$label/crash-files/$rel"
    done < <(find "$root/vscode-profile" -type f -name '*.dmp' -print0 2>/dev/null)
  fi
  {
    printf '=== Exact VS Code build metadata ===\n'
    cat "$OUT/vscode-version-metadata.txt"
    printf '\n=== Window helper and Wine combined stdout/stderr ===\n'
    cat "$OUT/$label/gui-output.log"
    printf '\n=== Window helper command exit status ===\n'
    cat "$OUT/$label/status.txt"
    printf '\n=== Electron/Chromium file log ===\n'
    if [[ -f "$OUT/$label/electron-debug.log" ]]; then
      cat "$OUT/$label/electron-debug.log"
    else
      cat "$OUT/$label/electron-log-status.txt"
    fi
  } > "$OUT/$label/vscode-gui-x64.log"
  limit_log "$OUT/$label/vscode-gui-x64.log"
  record_vscode_callsite "$label" "$p"
  stop_prefix "$p"
}

if [[ "$MODE" == "--baseline" ]]; then
  MSI="$INPUT/googlechromestandaloneenterprise64.msi"
  [[ -s "$MSI" ]] || { echo "Missing Chrome MSI" >&2; exit 1; }
  [[ "$(sha256sum "$MSI" | awk '{print $1}')" == "c91b7ae1978271471c109e5e6b7ca76780b2e61d2e2da1620f4bb45b5a1aad1a" ]] || {
    echo "Chrome MSI does not match 159.0.8154.59 baseline" >&2; exit 1; }
  { echo "EXPERIMENT 3: MSI tables"; msiinfo suminfo "$MSI" 2>&1 || true; msiinfo tables "$MSI"; } > "$OUT/chrome-msi-tables.txt"
  for table in Property CustomAction InstallExecuteSequence; do
    msiinfo export "$MSI" "$table" > "$OUT/chrome-msi-$table.idt" 2>&1 || true
  done

  new_prefix chrome-msi; chrome="$NEW_PREFIX"; mkdir -p "$chrome/drive_c/NexaOSCompat"
  # Stop Wine once so the initial registry hives are flushed before the baseline snapshot.
  stop_prefix "$chrome"
  snapshot "$chrome" chrome-before
  echo "EXPERIMENT 1: WINEDEBUG=+msi,+process; timeout=300s" > "$OUT/chrome-msi-result.txt"
  st="$(run_capture "$OUT/chrome-wine-debug.log" "$OUT/chrome-process-tree.log" "$OUT/chrome-x11-windows.log" \
    env WINEPREFIX="$chrome" WINEARCH=win64 WINEDEBUG=+msi,+process \
    timeout --signal=TERM --kill-after=5s 300s wine msiexec /i "$MSI" \
    NOGOOGLEUPDATEPING=1 /qn /norestart /l*v 'C:\NexaOSCompat\chrome-msi-install.log')"
  echo "MSI_PROCESS_EXIT=$st" >> "$OUT/chrome-msi-result.txt"
  stop_prefix "$chrome"
  [[ -s "$chrome/drive_c/NexaOSCompat/chrome-msi-install.log" ]] && \
    cp "$chrome/drive_c/NexaOSCompat/chrome-msi-install.log" "$OUT/chrome-msi-verbose.log" || true
  if [[ -s "$OUT/chrome-msi-verbose.log" ]]; then
    { grep -E '^Action (start|ended) .*: (DoInstall|InstallFinalize|INSTALL)\.' "$OUT/chrome-msi-verbose.log" || true
      grep -niE 'ProductState|ProductCode|ProductVersion|ProductName|Manufacturer|InstallCommand' "$OUT/chrome-msi-verbose.log" | tail -n 120 || true; } \
      > "$OUT/chrome-msi-action-property-summary.txt"
  fi
  snapshot "$chrome" chrome-after
  run_com_probe "$chrome" chrome
  snapshot "$chrome" chrome-after-com-probe
  diff -u "$OUT/chrome-after/files.txt" "$OUT/chrome-after-com-probe/files.txt" > "$OUT/chrome-com-probe-files.diff" || true
  for hive in system.reg user.reg userdef.reg; do
    diff -u "$OUT/chrome-after/hives/$hive" "$OUT/chrome-after-com-probe/hives/$hive" \
      > "$OUT/chrome-com-probe-$hive.diff" 2>/dev/null || true
  done
  diff -u "$OUT/chrome-before/files.txt" "$OUT/chrome-after/files.txt" > "$OUT/chrome-files.diff" || true
  for hive in system.reg user.reg userdef.reg; do
    before_hive="$OUT/chrome-before/hives/$hive"
    after_hive="$OUT/chrome-after/hives/$hive"
    if [[ -s "$before_hive" && -s "$after_hive" ]]; then
      diff -u "$before_hive" "$after_hive" > "$OUT/chrome-$hive.diff" || true
    elif [[ ! -s "$before_hive" && -s "$after_hive" ]]; then
      printf 'BASELINE_HIVE_MISSING=%s\n' "$hive" > "$OUT/chrome-$hive.diff"
    elif [[ -s "$before_hive" && ! -s "$after_hive" ]]; then
      printf 'POST_HIVE_MISSING=%s\n' "$hive" > "$OUT/chrome-$hive.diff"
    else
      printf 'HIVE_MISSING_BOTH_STATES=%s\n' "$hive" > "$OUT/chrome-$hive.diff"
    fi
  done
  find_chrome_logs "$chrome" "$OUT/chrome-temp-logs"
  find "$chrome/drive_c" -type f \( -iname chrome.exe -o -iname GoogleUpdate.exe -o -iname GoogleUpdateBroker.exe \) \
    -print > "$OUT/chrome-installed-executables.txt" 2>/dev/null || true
  echo "Experiment 4 = file inventories + registry-hive diffs; Experiment 5 = temp-log search." >> "$OUT/chrome-msi-result.txt"
  echo "ProductState in the install log is not treated as final product state." >> "$OUT/chrome-msi-result.txt"

  if [[ -s "$INPUT/ChromeSetup.exe" ]] && command -v osslsigncode >/dev/null 2>&1 \
      && osslsigncode verify -in "$INPUT/ChromeSetup.exe" > "$OUT/chrome-standard-signature.txt" 2>&1 \
      && grep -Fq 'CN=Google LLC' "$OUT/chrome-standard-signature.txt"; then
    new_prefix chrome-standard; setup="$NEW_PREFIX"; mkdir -p "$setup/drive_c/NexaOSCompat"
    echo "EXPERIMENT 6: Google standard online meta-installer; moving version, not version-matched to MSI." > "$OUT/chrome-standard-result.txt"
    echo "SHA256=$(sha256sum "$INPUT/ChromeSetup.exe" | awk '{print $1}')" >> "$OUT/chrome-standard-result.txt"
    sst="$(run_capture "$OUT/chrome-standard-output.log" "$OUT/chrome-standard-process-tree.log" "$OUT/chrome-standard-windows.log" \
      env WINEPREFIX="$setup" WINEARCH=win64 WINEDEBUG=-all \
      timeout --signal=TERM --kill-after=5s 240s wine "$INPUT/ChromeSetup.exe")"
    echo "BOOTSTRAPPER_EXIT=$sst" >> "$OUT/chrome-standard-result.txt"
    stop_prefix "$setup"; snapshot "$setup" chrome-standard-after
    find_chrome_logs "$setup" "$OUT/chrome-standard-temp-logs"
  else
    echo "SKIP: ChromeSetup.exe was absent or its Google LLC signature could not be verified; not executed." > "$OUT/chrome-standard-result.txt"
  fi

  root="$(vscode_root)"; record_vscode_version "$root"
  new_prefix vscode-cli; cli="$NEW_PREFIX"; cliapp="$(copy_vscode "$root" "$cli" vscode-cli)"
  run_capture "$OUT/vscode-cli-version.log" "$OUT/vscode-cli-process.log" "$OUT/vscode-cli-windows.log" \
    env WINEPREFIX="$cli" WINEARCH=win64 WINEDEBUG=+process timeout 25s wine "$cliapp/Code.exe" --version \
    > "$OUT/vscode-cli-status.txt"
  stop_prefix "$cli"
  new_prefix vscode-gui; gui="$NEW_PREFIX"; copy_vscode "$root" "$gui" vscode-stable-x64 >/dev/null
  run_vscode_gui vscode-stable-gui "$gui" 'C:\NexaOSCompat\real-apps\vscode-stable-x64\Code.exe'
  new_prefix electron-mini10; mini="$NEW_PREFIX"; miniapp="$(copy_vscode "$root" "$mini" electron-minimal)"
  make_minimal_electron "$miniapp"
  run_vscode_gui electron-minimal-wine10 "$mini" 'C:\NexaOSCompat\real-apps\electron-minimal\Code.exe'
fi

if [[ "$MODE" == "--compare" ]]; then
  WINE_VERSION_RAW="$(wine --version)"
  case "$WINE_VERSION_RAW" in
    *12.0-rc2*) COMPARE_LABEL="wine12rc2"; WINE_VERSION_DISPLAY="Wine 12.0-rc2" ;;
    *11.0*) COMPARE_LABEL="wine11"; WINE_VERSION_DISPLAY="Wine 11" ;;
    *10.0*) COMPARE_LABEL="wine10"; WINE_VERSION_DISPLAY="Wine 10" ;;
    *) echo "Unrecognized Wine runtime for controlled comparison: $WINE_VERSION_RAW" >&2; exit 2 ;;
  esac
  . /etc/os-release
  OS_DISPLAY="${PRETTY_NAME:-unknown Linux distribution}"
  MSI="$INPUT/googlechromestandaloneenterprise64.msi"
  [[ -s "$MSI" ]] || { echo "Missing Chrome MSI for ${WINE_VERSION_DISPLAY} comparison" >&2; exit 1; }
  [[ "$(sha256sum "$MSI" | awk '{print $1}')" == "c91b7ae1978271471c109e5e6b7ca76780b2e61d2e2da1620f4bb45b5a1aad1a" ]] || {
    echo "Chrome MSI does not match pinned 159.0.8154.59 baseline" >&2; exit 1; }
  new_prefix "chrome-msi-${COMPARE_LABEL}"; chrome="$NEW_PREFIX"
  mkdir -p "$chrome/drive_c/NexaOSCompat"
  stop_prefix "$chrome"
  snapshot "$chrome" chrome-${COMPARE_LABEL}-before
  echo "EXPERIMENT: exact Chrome Enterprise 159.0.8154.59 MSI under ${WINE_VERSION_DISPLAY}; WINEDEBUG=+msi,+process." \
    > "$OUT/chrome-${COMPARE_LABEL}-msi-result.txt"
  st="$(run_capture "$OUT/chrome-${COMPARE_LABEL}-process-debug.log" "$OUT/chrome-${COMPARE_LABEL}-process-tree.log" "$OUT/chrome-${COMPARE_LABEL}-x11-windows.log" \
    env WINEPREFIX="$chrome" WINEARCH=win64 WINEDEBUG=+msi,+process \
    timeout --signal=TERM --kill-after=5s 300s wine msiexec /i "$MSI" \
    NOGOOGLEUPDATEPING=1 /qn /norestart /l*v 'C:\NexaOSCompat\chrome-msi-install.log')"
  printf 'WINE_MSI_COMMAND_EXIT_STATUS=%s\n' "$st" >> "$OUT/chrome-${COMPARE_LABEL}-msi-result.txt"
  stop_prefix "$chrome"
  if [[ -s "$chrome/drive_c/NexaOSCompat/chrome-msi-install.log" ]]; then
    cp -- "$chrome/drive_c/NexaOSCompat/chrome-msi-install.log" "$OUT/chrome-${COMPARE_LABEL}-msi-verbose.log"
    limit_log "$OUT/chrome-${COMPARE_LABEL}-msi-verbose.log"
    {
      printf '\n--- action return sequence ---\n'
      grep -E '^Action (start|ended) .*: (DoInstall|InstallFinalize|INSTALL)\.' "$OUT/chrome-${COMPARE_LABEL}-msi-verbose.log" || true
      printf '\n--- updater and installer property references ---\n'
      grep -niE 'ProductState|ProductCode|ProductVersion|ProductName|Manufacturer|InstallCommand|Return value 3' \
        "$OUT/chrome-${COMPARE_LABEL}-msi-verbose.log" | tail -n 160 || true
    } >> "$OUT/chrome-${COMPARE_LABEL}-msi-result.txt"
  else
    echo "MSI_VERBOSE_LOG_NOT_CREATED=1" >> "$OUT/chrome-${COMPARE_LABEL}-msi-result.txt"
  fi
  snapshot "$chrome" chrome-${COMPARE_LABEL}-after
  run_com_probe "$chrome" chrome-${COMPARE_LABEL}
  snapshot "$chrome" chrome-${COMPARE_LABEL}-after-com-probe
  diff -u "$OUT/chrome-${COMPARE_LABEL}-after/files.txt" "$OUT/chrome-${COMPARE_LABEL}-after-com-probe/files.txt" \
    > "$OUT/chrome-${COMPARE_LABEL}-com-probe-files.diff" || true
  for hive in system.reg user.reg userdef.reg; do
    diff -u "$OUT/chrome-${COMPARE_LABEL}-after/hives/$hive" "$OUT/chrome-${COMPARE_LABEL}-after-com-probe/hives/$hive" \
      > "$OUT/chrome-${COMPARE_LABEL}-com-probe-$hive.diff" 2>/dev/null || true
  done
  diff -u "$OUT/chrome-${COMPARE_LABEL}-before/files.txt" "$OUT/chrome-${COMPARE_LABEL}-after/files.txt" \
    > "$OUT/chrome-${COMPARE_LABEL}-files.diff" || true
  for hive in system.reg user.reg userdef.reg; do
    before_hive="$OUT/chrome-${COMPARE_LABEL}-before/hives/$hive"
    after_hive="$OUT/chrome-${COMPARE_LABEL}-after/hives/$hive"
    if [[ -s "$before_hive" && -s "$after_hive" ]]; then
      diff -u "$before_hive" "$after_hive" > "$OUT/chrome-${COMPARE_LABEL}-$hive.diff" || true
    elif [[ ! -s "$before_hive" && -s "$after_hive" ]]; then
      printf 'BASELINE_HIVE_MISSING=%s\n' "$hive" > "$OUT/chrome-${COMPARE_LABEL}-$hive.diff"
    elif [[ -s "$before_hive" && ! -s "$after_hive" ]]; then
      printf 'POST_HIVE_MISSING=%s\n' "$hive" > "$OUT/chrome-${COMPARE_LABEL}-$hive.diff"
    else
      printf 'HIVE_MISSING_BOTH_STATES=%s\n' "$hive" > "$OUT/chrome-${COMPARE_LABEL}-$hive.diff"
    fi
  done
  find_chrome_logs "$chrome" "$OUT/chrome-${COMPARE_LABEL}-temp-logs"
  find "$chrome/drive_c" -type f \( -iname chrome.exe -o -iname GoogleUpdate.exe -o -iname GoogleUpdateBroker.exe \) \
    -print > "$OUT/chrome-${COMPARE_LABEL}-installed-executables.txt" 2>/dev/null || true
  {
    printf '%s Chrome MSI hash: %s\n' "$WINE_VERSION_DISPLAY" "$(sha256sum "$MSI" | awk '{print $1}')"
    for hive in system.reg user.reg userdef.reg; do
      file="$OUT/chrome-${COMPARE_LABEL}-after/hives/$hive"
      printf '\n[%s]\n' "$hive"
      if grep -qiE '8018F647|4B0E051D|GoogleUpdaterInternalService|LocalService' "$file"; then
        grep -niE '8018F647|4B0E051D|GoogleUpdaterInternalService|LocalService' "$file" || true
      else
        echo "No updater COM/service identifiers found in this hive."
      fi
    done
  } > "$OUT/chrome-${COMPARE_LABEL}-com-registration-summary.txt"

  root="$(vscode_root)"; record_vscode_version "$root"
  new_prefix "vscode-gui-${COMPARE_LABEL}"; gui="$NEW_PREFIX"; copy_vscode "$root" "$gui" vscode-stable-x64 >/dev/null
  run_vscode_gui vscode-stable-gui-${COMPARE_LABEL} "$gui" 'C:\NexaOSCompat\real-apps\vscode-stable-x64\Code.exe'
  new_prefix "electron-mini-${COMPARE_LABEL}"; mini="$NEW_PREFIX"; miniapp="$(copy_vscode "$root" "$mini" electron-minimal)"
  make_minimal_electron "$miniapp"
  run_vscode_gui electron-minimal-${COMPARE_LABEL} "$mini" 'C:\NexaOSCompat\real-apps\electron-minimal\Code.exe'
  {
    printf 'Wine runtime: %s\n' "$WINE_VERSION_RAW"
    printf 'Operating system: %s\n' "$OS_DISPLAY"
    printf '%s\n' 'This artifact captures one Wine runtime on one operating system. Cross-run differences must not be attributed to Wine version alone.'
  } > "$OUT/WINE_COMPARISON_LIMITATION.txt"
fi
echo "DIAGNOSTICS_CAPTURE_COMPLETE mode=$MODE output=$OUT"
 | head -n 32
          )
          printf 'X11_CODE_CLASS_WINDOW_COUNT=%s\n' "${#code_xids[@]}"
          for xid in "${code_xids[@]}"; do
            printf '\n=== X11 target window %s ===\n' "$xid"
            xwininfo -id "$xid" 2>&1 || true
            xprop -id "$xid" \
              WM_NAME _NET_WM_NAME WM_CLASS WM_STATE _NET_WM_PID \
              WM_CLIENT_MACHINE WM_HINTS _NET_WM_STATE \
              _NET_WM_WINDOW_TYPE WM_TRANSIENT_FOR 2>&1 || true
          done
        } >> "$properties"
      fi
    fi
    sample=$((sample + 1))
    sleep 0.5
  done
}
run_capture() {
  local log="$1" process_log="$2" window_log="$3"
  shift 3
  mkdir -p "$(dirname "$log")"; : > "$process_log"; : > "$window_log"
  "$@" > "$log" 2>&1 &
  local pid=$! sampler status=0
  sample_processes "$pid" "$process_log" "$window_log" & sampler=$!
  set +e; wait "$pid"; status=$?; set -e
  kill "$sampler" 2>/dev/null || true; wait "$sampler" 2>/dev/null || true
  limit_log "$log"; limit_log "$process_log"; limit_log "$window_log"
  echo "COMMAND_EXIT_STATUS=$status" >> "$log"
  echo "$status"
}
run_com_probe_one() {
  local prefix="$1" label="$2" arch="$3" probe="$4"
  run_capture "$OUT/$label-com-registry-probe-$arch.log" \
    "$OUT/$label-com-registry-probe-$arch-process-tree.log" \
    "$OUT/$label-com-registry-probe-$arch-windows.log" \
    env WINEPREFIX="$prefix" WINEARCH=win64 WINEDEBUG=+ole,+reg \
      timeout --signal=TERM --kill-after=5s 90s wine "$probe" \
      > "$OUT/$label-com-registry-probe-$arch-status.txt"
}
run_com_probe() {
  local prefix="$1" label="$2"
  run_com_probe_one "$prefix" "$label" x86 "$COM_PROBE"
  run_com_probe_one "$prefix" "$label" x64 "$COM_PROBE_X64"
  stop_prefix "$prefix"
}
snapshot() {
  local p="$1" name="$2" dest="$OUT/$2" rel f
  mkdir -p "$dest/hives"; : > "$dest/files.txt"
  for rel in 'drive_c/Program Files' 'drive_c/Program Files (x86)' 'drive_c/users' 'drive_c/windows/Temp'; do
    [[ -d "$p/$rel" ]] || continue
    find "$p/$rel" -type f -printf '%P\t%s\t%TY-%Tm-%TdT%TH:%TM:%TS\n' 2>/dev/null | sed "s#^#$rel/#" >> "$dest/files.txt" || true
  done
  sort -o "$dest/files.txt" "$dest/files.txt"
  for f in system.reg user.reg userdef.reg; do [[ -f "$p/$f" ]] && cp "$p/$f" "$dest/hives/$f" || true; done
}
find_chrome_logs() {
  local p="$1" dest="$2" f n=0 pattern
  mkdir -p "$dest"
  # Separate filename searches avoid shell-escaping problems with grouped find expressions.
  for pattern in chrome_installer.log '*omaha*.log' '*googleupdate*.log' updater.log updater_history.jsonl; do
    while IFS= read -r -d '' f; do
      n=$((n+1))
      printf '%s\n' "${f#"$p"/}" >> "$dest/paths.txt"
      cp -- "$f" "$dest/$(basename "$f").$n"
    done < <(find "$p/drive_c" -type f -iname "$pattern" -print0 2>/dev/null)
  done
  if [[ "$n" -gt 0 ]]; then
    printf 'COPIED_GOOGLE_UPDATER_LOG_COUNT=%s\n' "$n" > "$dest/CAPTURE_SUMMARY.txt"
  else
    echo "No Chrome/Omaha/GoogleUpdater logs found." > "$dest/NONE_FOUND.txt"
  fi
}
vscode_root() {
  local archive="$INPUT/vscode-win32-x64-stable.zip" dest="$WORK/vscode" code
  [[ -s "$archive" ]] || { echo "Missing VS Code archive" >&2; return 1; }
  [[ "$(sha256sum "$archive" | awk '{print $1}')" == "8c9d11299e55e46248c344542a9aa0b4943297ff06665fed4c3033b1c6e30f01" ]] || {
    echo "VS Code archive hash changed from verified baseline" >&2; return 1; }
  unzip -tqq "$archive"
  unzip -Z1 "$archive" | awk 'BEGIN{o=1} /^\// || /^[A-Za-z]:/ {o=0} {p=$0;gsub(/\\\\/,"/",p);if(p~/(^|\/)\.\.(\/|$)/)o=0} END{if(!o)exit 1}'
  mkdir -p "$dest"; unzip -q "$archive" -d "$dest"
  code="$(find "$dest" -type f -iname Code.exe -print -quit)"
  [[ -n "$code" && -s "$code" ]] || { echo "Code.exe missing" >&2; return 1; }
  [[ "$(sha256sum "$code" | awk '{print $1}')" == "5e7b5ef5514e5cbfe6011e374bc897f5f9afa7a6f4f05fadad9fc74036fc07f1" ]] || {
    echo "Code.exe hash changed from Authenticode-verified baseline" >&2; return 1; }
  dirname "$code"
}
record_vscode_version() {
  local root="$1"
  python3 - "$root" > "$OUT/vscode-version-metadata.txt" <<'PY'
import json, pathlib, sys
root=pathlib.Path(sys.argv[1])
for rel in ("resources/app/package.json","resources/app/product.json"):
 p=root/rel
 print("["+rel+"]")
 if not p.is_file(): print("MISSING"); continue
 try: d=json.loads(p.read_text(encoding="utf-8"))
 except Exception as e: print("JSON_ERROR",e); continue
 for k in ("name","version","commit","date","quality","electronVersion"):
  if k in d: print(k+"="+str(d[k]))
try: import pefile
except Exception as e: print("PEFILE_UNAVAILABLE",e); raise SystemExit(0)
pe=pefile.PE(str(root/"Code.exe"))
for fi in pe.FileInfo or []:
 for ent in fi:
  if getattr(ent,"Key",b"")==b"StringFileInfo":
   for table in getattr(ent,"StringTable",[]):
    for k,v in table.entries.items(): print(k.decode(errors="replace")+"="+v.decode(errors="replace"))
pe.close()
PY
  echo "ARCHIVE_SHA256=$(sha256sum "$INPUT/vscode-win32-x64-stable.zip" | awk '{print $1}')" >> "$OUT/vscode-version-metadata.txt"
  echo "CODE_EXE_SHA256=$(sha256sum "$root/Code.exe" | awk '{print $1}')" >> "$OUT/vscode-version-metadata.txt"
}
copy_vscode() {
  local root="$1" p="$2" name="$3" dest
  dest="$p/drive_c/NexaOSCompat/real-apps/$name"
  mkdir -p "$dest"; cp -a "$root/." "$dest/"; echo "$dest"
}
make_minimal_electron() {
  local app="$1" candidate target_app="" candidate_asar=""
  # The archive's active VS Code app is nested in a versioned directory
  # (for example, <hash>/resources/app). Replace that app, not an unused
  # similarly named directory at the archive root.
  while IFS= read -r -d '' candidate; do
    if [[ -d "$candidate/out" && -s "$candidate/package.json" ]]; then
      target_app="$candidate"
      break
    fi
  done < <(find "$app" -type d -path '*/resources/app' -print0 2>/dev/null)
  if [[ -z "$target_app" ]]; then
    while IFS= read -r -d '' candidate_asar; do
      target_app="$(dirname "$candidate_asar")/app"
      break
    done < <(find "$app" -type f -path '*/resources/app.asar' -print0 2>/dev/null)
  fi
  if [[ -z "$target_app" ]]; then
    echo "Could not identify the active packaged Electron resources/app directory under $app" >&2
    return 1
  fi
  printf '%s\n' "$target_app" > "$OUT/electron-minimal-effective-app-path.txt"
  rm -rf -- "$target_app" "$(dirname "$target_app")/app.asar"
  mkdir -p "$target_app"
  cat > "$target_app/package.json" <<'JSON'
{"name":"nexaos-electron-window-probe","version":"1.0.0","main":"main.js"}
JSON
  cat > "$target_app/main.js" <<'JS'
const fs = require('fs');
const { app, BrowserWindow } = require('electron');
app.whenReady().then(() => {
  fs.writeFileSync('C:\\NexaOSCompat\\electron-minimal-main-ran.txt',
    'NEXAOS_MINIMAL_ELECTRON_MAIN_RAN');
  const win = new BrowserWindow({
    width: 800,
    height: 600,
    show: true,
    title: 'NEXAOS_MINIMAL_ELECTRON_WINDOW'
  });
  win.loadURL('data:text/html;charset=utf-8,' +
    encodeURIComponent('<!doctype html><title>NEXAOS_MINIMAL_ELECTRON_WINDOW</title>' +
      '<h1>NEXAOS_MINIMAL_ELECTRON_WINDOW</h1>'));
});
app.on('window-all-closed', () => app.quit());
JS
}
run_vscode_gui() {
  local label="$1" p="$2" winapp="$3" root args
  root="$p/drive_c/NexaOSCompat"
  mkdir -p "$root/vscode-profile" "$root/vscode-extensions"
  echo 'NexaCompat editor diagnostics: UTF-8 Greek pi and Japanese kana.' > "$root/vscode-smoke.txt"
  args='--disable-gpu --no-sandbox --disable-extensions --enable-logging=file --log-file=C:\NexaOSCompat\electron-debug.log --v=1 --user-data-dir=C:\NexaOSCompat\vscode-profile --extensions-dir=C:\NexaOSCompat\vscode-extensions --new-window'
  # The caller redirects status output before function execution; create the case directory first.
  mkdir -p "$OUT/$label"
  run_capture "$OUT/$label/gui-output.log" "$OUT/$label/process-tree.log" "$OUT/$label/x11-windows.log" \
    env WINEPREFIX="$p" WINEARCH=win64 WINEDEBUG=+process \
      timeout --signal=TERM --kill-after=5s 180s wine "$HELPER" "$winapp" \
      'C:\NexaOSCompat\vscode-smoke.txt' "$args" > "$OUT/$label/status.txt"
  if [[ -f "$root/electron-debug.log" && ! -L "$root/electron-debug.log" ]]; then
    cp "$root/electron-debug.log" "$OUT/$label/electron-debug.log"
    limit_log "$OUT/$label/electron-debug.log"
  else
    echo 'ELECTRON_LOG_NOT_CREATED' > "$OUT/$label/electron-log-status.txt"
  fi
  find "$root/vscode-profile" -maxdepth 4 -type f -printf '%P\t%s\n' 2>/dev/null | sort > "$OUT/$label/user-data-dir-files.txt" || true
  if [[ "$winapp" == *'\electron-minimal\Code.exe' ]]; then
    if [[ -s "$root/electron-minimal-main-ran.txt" && ! -L "$root/electron-minimal-main-ran.txt" ]]; then
      cp -- "$root/electron-minimal-main-ran.txt" "$OUT/$label/electron-minimal-main-ran.txt"
      printf 'MINIMAL_ELECTRON_MAIN_MARKER=present\n' > "$OUT/$label/minimal-electron-control.txt"
    else
      printf 'MINIMAL_ELECTRON_MAIN_MARKER=missing\n' > "$OUT/$label/minimal-electron-control.txt"
    fi
  fi
  if [[ -d "$root/vscode-profile" ]]; then
    while IFS= read -r -d '' crash_file; do
      rel="${crash_file#"$root"/}"
      mkdir -p "$OUT/$label/crash-files/$(dirname "$rel")"
      cp -- "$crash_file" "$OUT/$label/crash-files/$rel"
    done < <(find "$root/vscode-profile" -type f -name '*.dmp' -print0 2>/dev/null)
  fi
  {
    printf '=== Exact VS Code build metadata ===\n'
    cat "$OUT/vscode-version-metadata.txt"
    printf '\n=== Window helper and Wine combined stdout/stderr ===\n'
    cat "$OUT/$label/gui-output.log"
    printf '\n=== Window helper command exit status ===\n'
    cat "$OUT/$label/status.txt"
    printf '\n=== Electron/Chromium file log ===\n'
    if [[ -f "$OUT/$label/electron-debug.log" ]]; then
      cat "$OUT/$label/electron-debug.log"
    else
      cat "$OUT/$label/electron-log-status.txt"
    fi
  } > "$OUT/$label/vscode-gui-x64.log"
  limit_log "$OUT/$label/vscode-gui-x64.log"
  stop_prefix "$p"
}

if [[ "$MODE" == "--baseline" ]]; then
  MSI="$INPUT/googlechromestandaloneenterprise64.msi"
  [[ -s "$MSI" ]] || { echo "Missing Chrome MSI" >&2; exit 1; }
  [[ "$(sha256sum "$MSI" | awk '{print $1}')" == "c91b7ae1978271471c109e5e6b7ca76780b2e61d2e2da1620f4bb45b5a1aad1a" ]] || {
    echo "Chrome MSI does not match 159.0.8154.59 baseline" >&2; exit 1; }
  { echo "EXPERIMENT 3: MSI tables"; msiinfo suminfo "$MSI" 2>&1 || true; msiinfo tables "$MSI"; } > "$OUT/chrome-msi-tables.txt"
  for table in Property CustomAction InstallExecuteSequence; do
    msiinfo export "$MSI" "$table" > "$OUT/chrome-msi-$table.idt" 2>&1 || true
  done

  new_prefix chrome-msi; chrome="$NEW_PREFIX"; mkdir -p "$chrome/drive_c/NexaOSCompat"
  # Stop Wine once so the initial registry hives are flushed before the baseline snapshot.
  stop_prefix "$chrome"
  snapshot "$chrome" chrome-before
  echo "EXPERIMENT 1: WINEDEBUG=+msi,+process; timeout=300s" > "$OUT/chrome-msi-result.txt"
  st="$(run_capture "$OUT/chrome-wine-debug.log" "$OUT/chrome-process-tree.log" "$OUT/chrome-x11-windows.log" \
    env WINEPREFIX="$chrome" WINEARCH=win64 WINEDEBUG=+msi,+process \
    timeout --signal=TERM --kill-after=5s 300s wine msiexec /i "$MSI" \
    NOGOOGLEUPDATEPING=1 /qn /norestart /l*v 'C:\NexaOSCompat\chrome-msi-install.log')"
  echo "MSI_PROCESS_EXIT=$st" >> "$OUT/chrome-msi-result.txt"
  stop_prefix "$chrome"
  [[ -s "$chrome/drive_c/NexaOSCompat/chrome-msi-install.log" ]] && \
    cp "$chrome/drive_c/NexaOSCompat/chrome-msi-install.log" "$OUT/chrome-msi-verbose.log" || true
  if [[ -s "$OUT/chrome-msi-verbose.log" ]]; then
    { grep -E '^Action (start|ended) .*: (DoInstall|InstallFinalize|INSTALL)\.' "$OUT/chrome-msi-verbose.log" || true
      grep -niE 'ProductState|ProductCode|ProductVersion|ProductName|Manufacturer|InstallCommand' "$OUT/chrome-msi-verbose.log" | tail -n 120 || true; } \
      > "$OUT/chrome-msi-action-property-summary.txt"
  fi
  snapshot "$chrome" chrome-after
  run_com_probe "$chrome" chrome
  snapshot "$chrome" chrome-after-com-probe
  diff -u "$OUT/chrome-after/files.txt" "$OUT/chrome-after-com-probe/files.txt" > "$OUT/chrome-com-probe-files.diff" || true
  for hive in system.reg user.reg userdef.reg; do
    diff -u "$OUT/chrome-after/hives/$hive" "$OUT/chrome-after-com-probe/hives/$hive" \
      > "$OUT/chrome-com-probe-$hive.diff" 2>/dev/null || true
  done
  diff -u "$OUT/chrome-before/files.txt" "$OUT/chrome-after/files.txt" > "$OUT/chrome-files.diff" || true
  for hive in system.reg user.reg userdef.reg; do
    before_hive="$OUT/chrome-before/hives/$hive"
    after_hive="$OUT/chrome-after/hives/$hive"
    if [[ -s "$before_hive" && -s "$after_hive" ]]; then
      diff -u "$before_hive" "$after_hive" > "$OUT/chrome-$hive.diff" || true
    elif [[ ! -s "$before_hive" && -s "$after_hive" ]]; then
      printf 'BASELINE_HIVE_MISSING=%s\n' "$hive" > "$OUT/chrome-$hive.diff"
    elif [[ -s "$before_hive" && ! -s "$after_hive" ]]; then
      printf 'POST_HIVE_MISSING=%s\n' "$hive" > "$OUT/chrome-$hive.diff"
    else
      printf 'HIVE_MISSING_BOTH_STATES=%s\n' "$hive" > "$OUT/chrome-$hive.diff"
    fi
  done
  find_chrome_logs "$chrome" "$OUT/chrome-temp-logs"
  find "$chrome/drive_c" -type f \( -iname chrome.exe -o -iname GoogleUpdate.exe -o -iname GoogleUpdateBroker.exe \) \
    -print > "$OUT/chrome-installed-executables.txt" 2>/dev/null || true
  echo "Experiment 4 = file inventories + registry-hive diffs; Experiment 5 = temp-log search." >> "$OUT/chrome-msi-result.txt"
  echo "ProductState in the install log is not treated as final product state." >> "$OUT/chrome-msi-result.txt"

  if [[ -s "$INPUT/ChromeSetup.exe" ]] && command -v osslsigncode >/dev/null 2>&1 \
      && osslsigncode verify -in "$INPUT/ChromeSetup.exe" > "$OUT/chrome-standard-signature.txt" 2>&1 \
      && grep -Fq 'CN=Google LLC' "$OUT/chrome-standard-signature.txt"; then
    new_prefix chrome-standard; setup="$NEW_PREFIX"; mkdir -p "$setup/drive_c/NexaOSCompat"
    echo "EXPERIMENT 6: Google standard online meta-installer; moving version, not version-matched to MSI." > "$OUT/chrome-standard-result.txt"
    echo "SHA256=$(sha256sum "$INPUT/ChromeSetup.exe" | awk '{print $1}')" >> "$OUT/chrome-standard-result.txt"
    sst="$(run_capture "$OUT/chrome-standard-output.log" "$OUT/chrome-standard-process-tree.log" "$OUT/chrome-standard-windows.log" \
      env WINEPREFIX="$setup" WINEARCH=win64 WINEDEBUG=-all \
      timeout --signal=TERM --kill-after=5s 240s wine "$INPUT/ChromeSetup.exe")"
    echo "BOOTSTRAPPER_EXIT=$sst" >> "$OUT/chrome-standard-result.txt"
    stop_prefix "$setup"; snapshot "$setup" chrome-standard-after
    find_chrome_logs "$setup" "$OUT/chrome-standard-temp-logs"
  else
    echo "SKIP: ChromeSetup.exe was absent or its Google LLC signature could not be verified; not executed." > "$OUT/chrome-standard-result.txt"
  fi

  root="$(vscode_root)"; record_vscode_version "$root"
  new_prefix vscode-cli; cli="$NEW_PREFIX"; cliapp="$(copy_vscode "$root" "$cli" vscode-cli)"
  run_capture "$OUT/vscode-cli-version.log" "$OUT/vscode-cli-process.log" "$OUT/vscode-cli-windows.log" \
    env WINEPREFIX="$cli" WINEARCH=win64 WINEDEBUG=+process timeout 25s wine "$cliapp/Code.exe" --version \
    > "$OUT/vscode-cli-status.txt"
  stop_prefix "$cli"
  new_prefix vscode-gui; gui="$NEW_PREFIX"; copy_vscode "$root" "$gui" vscode-stable-x64 >/dev/null
  run_vscode_gui vscode-stable-gui "$gui" 'C:\NexaOSCompat\real-apps\vscode-stable-x64\Code.exe'
  new_prefix electron-mini10; mini="$NEW_PREFIX"; miniapp="$(copy_vscode "$root" "$mini" electron-minimal)"
  make_minimal_electron "$miniapp"
  run_vscode_gui electron-minimal-wine10 "$mini" 'C:\NexaOSCompat\real-apps\electron-minimal\Code.exe'
fi

if [[ "$MODE" == "--compare" ]]; then
  WINE_VERSION_RAW="$(wine --version)"
  case "$WINE_VERSION_RAW" in
    *12.0-rc2*) COMPARE_LABEL="wine12rc2"; WINE_VERSION_DISPLAY="Wine 12.0-rc2" ;;
    *11.0*) COMPARE_LABEL="wine11"; WINE_VERSION_DISPLAY="Wine 11" ;;
    *10.0*) COMPARE_LABEL="wine10"; WINE_VERSION_DISPLAY="Wine 10" ;;
    *) echo "Unrecognized Wine runtime for controlled comparison: $WINE_VERSION_RAW" >&2; exit 2 ;;
  esac
  . /etc/os-release
  OS_DISPLAY="${PRETTY_NAME:-unknown Linux distribution}"
  MSI="$INPUT/googlechromestandaloneenterprise64.msi"
  [[ -s "$MSI" ]] || { echo "Missing Chrome MSI for ${WINE_VERSION_DISPLAY} comparison" >&2; exit 1; }
  [[ "$(sha256sum "$MSI" | awk '{print $1}')" == "c91b7ae1978271471c109e5e6b7ca76780b2e61d2e2da1620f4bb45b5a1aad1a" ]] || {
    echo "Chrome MSI does not match pinned 159.0.8154.59 baseline" >&2; exit 1; }
  new_prefix "chrome-msi-${COMPARE_LABEL}"; chrome="$NEW_PREFIX"
  mkdir -p "$chrome/drive_c/NexaOSCompat"
  stop_prefix "$chrome"
  snapshot "$chrome" chrome-${COMPARE_LABEL}-before
  echo "EXPERIMENT: exact Chrome Enterprise 159.0.8154.59 MSI under ${WINE_VERSION_DISPLAY}; WINEDEBUG=+msi,+process." \
    > "$OUT/chrome-${COMPARE_LABEL}-msi-result.txt"
  st="$(run_capture "$OUT/chrome-${COMPARE_LABEL}-process-debug.log" "$OUT/chrome-${COMPARE_LABEL}-process-tree.log" "$OUT/chrome-${COMPARE_LABEL}-x11-windows.log" \
    env WINEPREFIX="$chrome" WINEARCH=win64 WINEDEBUG=+msi,+process \
    timeout --signal=TERM --kill-after=5s 300s wine msiexec /i "$MSI" \
    NOGOOGLEUPDATEPING=1 /qn /norestart /l*v 'C:\NexaOSCompat\chrome-msi-install.log')"
  printf 'WINE_MSI_COMMAND_EXIT_STATUS=%s\n' "$st" >> "$OUT/chrome-${COMPARE_LABEL}-msi-result.txt"
  stop_prefix "$chrome"
  if [[ -s "$chrome/drive_c/NexaOSCompat/chrome-msi-install.log" ]]; then
    cp -- "$chrome/drive_c/NexaOSCompat/chrome-msi-install.log" "$OUT/chrome-${COMPARE_LABEL}-msi-verbose.log"
    limit_log "$OUT/chrome-${COMPARE_LABEL}-msi-verbose.log"
    {
      printf '\n--- action return sequence ---\n'
      grep -E '^Action (start|ended) .*: (DoInstall|InstallFinalize|INSTALL)\.' "$OUT/chrome-${COMPARE_LABEL}-msi-verbose.log" || true
      printf '\n--- updater and installer property references ---\n'
      grep -niE 'ProductState|ProductCode|ProductVersion|ProductName|Manufacturer|InstallCommand|Return value 3' \
        "$OUT/chrome-${COMPARE_LABEL}-msi-verbose.log" | tail -n 160 || true
    } >> "$OUT/chrome-${COMPARE_LABEL}-msi-result.txt"
  else
    echo "MSI_VERBOSE_LOG_NOT_CREATED=1" >> "$OUT/chrome-${COMPARE_LABEL}-msi-result.txt"
  fi
  snapshot "$chrome" chrome-${COMPARE_LABEL}-after
  run_com_probe "$chrome" chrome-${COMPARE_LABEL}
  snapshot "$chrome" chrome-${COMPARE_LABEL}-after-com-probe
  diff -u "$OUT/chrome-${COMPARE_LABEL}-after/files.txt" "$OUT/chrome-${COMPARE_LABEL}-after-com-probe/files.txt" \
    > "$OUT/chrome-${COMPARE_LABEL}-com-probe-files.diff" || true
  for hive in system.reg user.reg userdef.reg; do
    diff -u "$OUT/chrome-${COMPARE_LABEL}-after/hives/$hive" "$OUT/chrome-${COMPARE_LABEL}-after-com-probe/hives/$hive" \
      > "$OUT/chrome-${COMPARE_LABEL}-com-probe-$hive.diff" 2>/dev/null || true
  done
  diff -u "$OUT/chrome-${COMPARE_LABEL}-before/files.txt" "$OUT/chrome-${COMPARE_LABEL}-after/files.txt" \
    > "$OUT/chrome-${COMPARE_LABEL}-files.diff" || true
  for hive in system.reg user.reg userdef.reg; do
    before_hive="$OUT/chrome-${COMPARE_LABEL}-before/hives/$hive"
    after_hive="$OUT/chrome-${COMPARE_LABEL}-after/hives/$hive"
    if [[ -s "$before_hive" && -s "$after_hive" ]]; then
      diff -u "$before_hive" "$after_hive" > "$OUT/chrome-${COMPARE_LABEL}-$hive.diff" || true
    elif [[ ! -s "$before_hive" && -s "$after_hive" ]]; then
      printf 'BASELINE_HIVE_MISSING=%s\n' "$hive" > "$OUT/chrome-${COMPARE_LABEL}-$hive.diff"
    elif [[ -s "$before_hive" && ! -s "$after_hive" ]]; then
      printf 'POST_HIVE_MISSING=%s\n' "$hive" > "$OUT/chrome-${COMPARE_LABEL}-$hive.diff"
    else
      printf 'HIVE_MISSING_BOTH_STATES=%s\n' "$hive" > "$OUT/chrome-${COMPARE_LABEL}-$hive.diff"
    fi
  done
  find_chrome_logs "$chrome" "$OUT/chrome-${COMPARE_LABEL}-temp-logs"
  find "$chrome/drive_c" -type f \( -iname chrome.exe -o -iname GoogleUpdate.exe -o -iname GoogleUpdateBroker.exe \) \
    -print > "$OUT/chrome-${COMPARE_LABEL}-installed-executables.txt" 2>/dev/null || true
  {
    printf '%s Chrome MSI hash: %s\n' "$WINE_VERSION_DISPLAY" "$(sha256sum "$MSI" | awk '{print $1}')"
    for hive in system.reg user.reg userdef.reg; do
      file="$OUT/chrome-${COMPARE_LABEL}-after/hives/$hive"
      printf '\n[%s]\n' "$hive"
      if grep -qiE '8018F647|4B0E051D|GoogleUpdaterInternalService|LocalService' "$file"; then
        grep -niE '8018F647|4B0E051D|GoogleUpdaterInternalService|LocalService' "$file" || true
      else
        echo "No updater COM/service identifiers found in this hive."
      fi
    done
  } > "$OUT/chrome-${COMPARE_LABEL}-com-registration-summary.txt"

  root="$(vscode_root)"; record_vscode_version "$root"
  new_prefix "vscode-gui-${COMPARE_LABEL}"; gui="$NEW_PREFIX"; copy_vscode "$root" "$gui" vscode-stable-x64 >/dev/null
  run_vscode_gui vscode-stable-gui-${COMPARE_LABEL} "$gui" 'C:\NexaOSCompat\real-apps\vscode-stable-x64\Code.exe'
  new_prefix "electron-mini-${COMPARE_LABEL}"; mini="$NEW_PREFIX"; miniapp="$(copy_vscode "$root" "$mini" electron-minimal)"
  make_minimal_electron "$miniapp"
  run_vscode_gui electron-minimal-${COMPARE_LABEL} "$mini" 'C:\NexaOSCompat\real-apps\electron-minimal\Code.exe'
  {
    printf 'Wine runtime: %s\n' "$WINE_VERSION_RAW"
    printf 'Operating system: %s\n' "$OS_DISPLAY"
    printf '%s\n' 'This artifact captures one Wine runtime on one operating system. Cross-run differences must not be attributed to Wine version alone.'
  } > "$OUT/WINE_COMPARISON_LIMITATION.txt"
fi
echo "DIAGNOSTICS_CAPTURE_COMPLETE mode=$MODE output=$OUT"
