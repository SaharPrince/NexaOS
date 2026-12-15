#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

: "${NEXAOS_UI_AB_OUTPUT:?NEXAOS_UI_AB_OUTPUT is required}"
: "${NEXAOS_UI_AB_INPUT:?NEXAOS_UI_AB_INPUT is required}"
: "${NEXAOS_UI_AB_HELPER:?NEXAOS_UI_AB_HELPER is required}"
: "${NEXAOS_UI_AB_PATCHED_DLL:?NEXAOS_UI_AB_PATCHED_DLL is required}"

OUT="$NEXAOS_UI_AB_OUTPUT"
INPUT="$NEXAOS_UI_AB_INPUT"
HELPER="$NEXAOS_UI_AB_HELPER"
PATCHED_DLL="$NEXAOS_UI_AB_PATCHED_DLL"
ARCHIVE="$INPUT/vscode-win32-x64-stable.zip"
WORK="$(mktemp -d /tmp/nexaos-textscale-ab.XXXXXX)"
mkdir -p "$OUT"
chmod 0700 "$WORK"

cleanup() {
  for prefix in "$WORK"/prefix-*; do
    [[ -d "$prefix" ]] || continue
    WINEPREFIX="$prefix" timeout 10s wineserver -k >/dev/null 2>&1 || true
    WINEPREFIX="$prefix" timeout 10s wineserver -w >/dev/null 2>&1 || true
  done
  rm -rf -- "$WORK"
}
trap cleanup EXIT

for command in wine wineboot winecfg wineserver timeout unzip sha256sum x86_64-w64-mingw32-gcc ps pgrep xwininfo; do
  command -v "$command" >/dev/null 2>&1 || { echo "Missing dependency: $command" >&2; exit 2; }
done
[[ -f "$ARCHIVE" && ! -L "$ARCHIVE" && -s "$ARCHIVE" ]] || { echo "Pinned VS Code archive missing" >&2; exit 2; }
[[ -f "$HELPER" && ! -L "$HELPER" && -s "$HELPER" ]] || { echo "Strict GUI helper missing" >&2; exit 2; }
[[ -f "$PATCHED_DLL" && ! -L "$PATCHED_DLL" && -s "$PATCHED_DLL" ]] || { echo "Test-only patched windows.ui.dll missing" >&2; exit 2; }
grep -aFq 'Wine builtin DLL' "$PATCHED_DLL" || { echo "Patched PE is missing Wine's builtin-DLL signature" >&2; exit 2; }
[[ "$(wine --version)" == *"10.0"* ]] || { echo "Expected Wine 10.0; found $(wine --version)" >&2; exit 2; }
printf '%s  %s\n' '8c9d11299e55e46248c344542a9aa0b4943297ff06665fed4c3033b1c6e30f01' "$ARCHIVE" | sha256sum --check -
unzip -tqq "$ARCHIVE"

printf 'Wine runtime: %s\n' "$(wine --version)" | tee "$OUT/environment.txt"
. /etc/os-release
printf 'Host OS: %s\n' "$PRETTY_NAME" | tee -a "$OUT/environment.txt"
printf 'Patched windows.ui.dll SHA-256: %s\n' "$(sha256sum "$PATCHED_DLL" | awk '{print $1}')" | tee -a "$OUT/environment.txt"
printf 'Strict GUI helper SHA-256: %s\n' "$(sha256sum "$HELPER" | awk '{print $1}')" | tee -a "$OUT/environment.txt"

APP_SOURCE="$WORK/vscode-source"
mkdir -p "$APP_SOURCE"
unzip -q "$ARCHIVE" -d "$APP_SOURCE"
CODE_EXE="$(find "$APP_SOURCE" -maxdepth 6 -type f -iname Code.exe -print -quit)"
[[ -n "$CODE_EXE" && -s "$CODE_EXE" ]] || { echo "Code.exe not found in pinned archive" >&2; exit 1; }
CODE_SHA="$(sha256sum "$CODE_EXE" | awk '{print $1}')"
[[ "$CODE_SHA" == '5e7b5ef5514e5cbfe6011e374bc897f5f9afa7a6f4f05fadad9fc74036fc07f1' ]] || { echo "Unexpected Code.exe hash: $CODE_SHA" >&2; exit 1; }
APP_ROOT="$(dirname "$CODE_EXE")"
APP_RELATIVE="$(realpath --relative-to="$APP_ROOT" "$CODE_EXE")"
APP_RELATIVE_WIN="$(printf '%s' "$APP_RELATIVE" | tr '/' '\\')"
APP_MANIFEST="$(find "$APP_SOURCE" -path '*/resources/app/package.json' -type f -print -quit)"
[[ -n "$APP_MANIFEST" && -s "$APP_MANIFEST" ]] || { echo "VS Code app manifest missing" >&2; exit 1; }
APP_VERSION="$(python3 - "$APP_MANIFEST" <<'PY'
import json,sys
with open(sys.argv[1],encoding="utf-8") as f:
    print(json.load(f).get("version", "unknown"))
PY
)"
[[ "$APP_VERSION" == "1.150.0" ]] || { echo "Expected VS Code 1.150.0; found $APP_VERSION" >&2; exit 1; }
printf 'VS Code version: %s\nCode.exe SHA-256: %s\n' "$APP_VERSION" "$CODE_SHA" | tee -a "$OUT/environment.txt"

find_minimal_app_dir() {
  local root="$1" candidate
  while IFS= read -r -d '' candidate; do
    if [[ -d "$candidate/out" && -s "$candidate/package.json" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done < <(find "$root" -type d -path '*/resources/app' -print0 2>/dev/null)
  return 1
}

prepare_prefix() {
  local prefix="$1"
  mkdir -m 0700 -p "$prefix"
  WINEPREFIX="$prefix" WINEARCH=win64 WINEDEBUG=-all timeout 90s wineboot --init > "$OUT/$(basename "$prefix")-prefix.log" 2>&1
  WINEPREFIX="$prefix" WINEARCH=win64 WINEDEBUG=-all timeout 45s winecfg -v win10 >> "$OUT/$(basename "$prefix")-prefix.log" 2>&1
  local registry
  registry="$(WINEPREFIX="$prefix" WINEARCH=win64 WINEDEBUG=-all timeout 30s wine reg query 'HKLM\Software\Microsoft\Windows NT\CurrentVersion' 2>&1)"
  printf '%s\n' "$registry" >> "$OUT/$(basename "$prefix")-prefix.log"
  grep -Eiq 'ProductName[[:space:]]+REG_SZ[[:space:]]+Microsoft Windows 10([[:space:]]|$)' <<< "$registry" || {
    echo "Prefix did not report Windows 10: $prefix" >&2
    return 1
  }
}

sample_host_processes() {
  local pid="$1" logfile="$2" winlog="$3"
  while kill -0 "$pid" 2>/dev/null; do
    {
      date -u '+%Y-%m-%dT%H:%M:%SZ'
      ps -u "$(id -un)" -o pid,ppid,stat,etime,args --forest | grep -E '[C]ode\.exe|[w]ine .*real-app-window-smoke|[w]ineserver' || true
    } >> "$logfile"
    {
      date -u '+%Y-%m-%dT%H:%M:%SZ'
      xwininfo -root -tree 2>&1 || true
    } >> "$winlog"
    sleep 0.5
  done
}

run_case() {
  local arm="$1" app_kind="$2"
  local prefix="$WORK/prefix-$arm-$app_kind"
  local app_name target_dir win_path doc_path doc_unix
  local case_dir="$OUT/$arm-$app_kind"
  local gui_log="$case_dir/gui-and-wine.log"
  local process_log="$case_dir/host-process-tree.log"
  local window_log="$case_dir/x11-windows.log"
  local electron_log="$case_dir/electron-debug.log"
  local result_file="$case_dir/result.txt"
  local status=0
  mkdir -p "$case_dir"
  prepare_prefix "$prefix"
  if [[ "$app_kind" == "minimal-electron" ]]; then app_name="electron-minimal"; else app_name="vscode-stable-x64"; fi
  target_dir="$prefix/drive_c/NexaOSCompat/real-apps/$app_name"
  mkdir -p "$target_dir" "$prefix/drive_c/NexaOSCompat/vscode-profile" "$prefix/drive_c/NexaOSCompat/vscode-extensions"
  cp -a "$APP_ROOT/." "$target_dir/"
  doc_unix="$prefix/drive_c/NexaOSCompat/vscode-smoke.txt"
  printf 'NexaOS TextScaleFactor controlled A/B: UTF-8 Greek pi and Japanese kana.\n' > "$doc_unix"
  doc_path='C:\NexaOSCompat\vscode-smoke.txt'
  win_path="C:\NexaOSCompat\real-apps\\$app_name\\$APP_RELATIVE_WIN"
  if [[ "$app_kind" == "minimal-electron" ]]; then
    local mini_app
    mini_app="$(find_minimal_app_dir "$target_dir")" || { echo "Active VS Code resources/app was not found" >&2; return 1; }
    rm -rf -- "$mini_app" "$(dirname "$mini_app")/app.asar"
    mkdir -p "$mini_app"
    cat > "$mini_app/package.json" <<'JSON'
{"name":"nexaos-electron-window-probe","version":"1.0.0","main":"main.js"}
JSON
    cat > "$mini_app/main.js" <<'JS'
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
  fi
  [[ -f "$target_dir/$APP_RELATIVE" ]] || { echo "Staged Code.exe missing" >&2; return 1; }
  [[ "$(sha256sum "$target_dir/$APP_RELATIVE" | awk '{print $1}')" == "$CODE_SHA" ]] || { echo "Staged Code.exe was hash mismatch" >&2; return 1; }

  local vscode_args='--disable-gpu --no-sandbox --disable-extensions --enable-logging=file --log-file=C:\NexaOSCompat\electron-debug.log --v=1 --user-data-dir=C:\NexaOSCompat\vscode-profile --extensions-dir=C:\NexaOSCompat\vscode-extensions --new-window'
  # Both arms use the same builtin override. The workflow swaps only the
  # installed Wine builtin in its disposable Debian container before each
  # case, so the loaded module—not a native-prefix DLL—is the controlled input.
  local -a patch_env=("WINEDLLOVERRIDES=windows.ui=b")
  printf 'CASE=%s APP=%s VERSION=%s CODE_SHA256=%s\n' "$arm" "$app_kind" "$APP_VERSION" "$CODE_SHA" | tee "$result_file"
  if [[ "$arm" == "patched-getter" ]]; then
    printf 'PATCHED_DLL_SHA256=%s\n' "$(sha256sum "$PATCHED_DLL" | awk '{print $1}')" | tee -a "$result_file"
  fi

  env WINEPREFIX="$prefix" WINEARCH=win64 WINEDEBUG=+process,+ui,+virtual,+seh,+loaddll \
    NEXAOS_VSCODE_AB_DIAGNOSTICS=1 NEXAOS_VSCODE_AB_SOAK_SECONDS=55 \
    "${patch_env[@]}" timeout --signal=TERM --kill-after=5s 100s \
    wine "$HELPER" "$win_path" "$doc_path" "$vscode_args" > "$gui_log" 2>&1 &
  local runner_pid=$! sampler_pid
  sample_host_processes "$runner_pid" "$process_log" "$window_log" & sampler_pid=$!
  set +e
  wait "$runner_pid"
  status=$?
  set -e
  kill "$sampler_pid" 2>/dev/null || true
  wait "$sampler_pid" 2>/dev/null || true
  printf 'HELPER_EXIT=%s\n' "$status" | tee -a "$result_file"
  if [[ -f "$gui_log" && "$(stat -c '%s' "$gui_log")" -gt 20971520 ]]; then
    local trimmed="$gui_log.trim"
    { head -c 16777216 "$gui_log"; printf '\n--- LOG TRUNCATED; omitted middle section ---\n'; tail -c 4194304 "$gui_log"; } > "$trimmed"
    mv -- "$trimmed" "$gui_log"
  fi
  [[ -s "$prefix/drive_c/NexaOSCompat/electron-debug.log" ]] && cp -- "$prefix/drive_c/NexaOSCompat/electron-debug.log" "$electron_log" || :

  local getter_count stack_count marker_count loader_count main_marker caller_unique_count
  getter_count="$(grep -c 'uisettings2_get_TextScaleFactor' "$gui_log" || true)"
  stack_count="$(grep -c 'virtual_setup_exception stack overflow' "$gui_log" || true)"
  marker_count="$(grep -c 'NEXAOS_TEST_ONLY_TEXT_SCALE_FACTOR=1.0' "$gui_log" || true)"
  loader_count="$(grep -Eic 'loaddll.*Loaded .*windows[.]ui[.]dll.*: builtin' "$gui_log" || true)"
  grep -Ei 'loaddll.*windows[.]ui[.]dll' "$gui_log" > "$case_dir/windows-ui-loader.log" || true
  grep -oE 'NEXAOS_TEST_ONLY_TEXT_SCALE_FACTOR=1.0 caller=0x?[[:xdigit:]]+' "$gui_log" \
    | sed 's/.*caller=//' | sort | uniq -c | sort -nr \
    > "$case_dir/getter-caller-frequency.txt" || true
  caller_unique_count="$(wc -l < "$case_dir/getter-caller-frequency.txt" | tr -d ' ')"
  if [[ -s "$prefix/drive_c/NexaOSCompat/electron-minimal-main-ran.txt" ]]; then main_marker=present; else main_marker=absent; fi
  {
    printf 'TEXT_SCALE_FACTOR_GETTER_CALLS=%s\n' "$getter_count"
    printf 'STACK_OVERFLOW_COUNT=%s\n' "$stack_count"
    printf 'PATCH_MARKER_COUNT=%s\n' "$marker_count"
    printf 'GETTER_CALLER_UNIQUE_COUNT=%s\n' "$caller_unique_count"
    printf 'WINDOWS_UI_BUILTIN_LOADER_ENTRIES=%s\n' "$loader_count"
    printf 'MINIMAL_MAIN_MARKER=%s\n' "$main_marker"
    printf 'HOST_BROWSER_PROCESS_COUNT=%s\n' "$(grep -c -- '--type=browser' "$process_log" || true)"
    printf 'HOST_RENDERER_PROCESS_COUNT=%s\n' "$(grep -c -- '--type=renderer' "$process_log" || true)"
    printf 'HOST_GPU_PROCESS_COUNT=%s\n' "$(grep -c -- '--type=gpu-process' "$process_log" || true)"
    printf 'HOST_UTILITY_PROCESS_COUNT=%s\n' "$(grep -c -- '--type=utility' "$process_log" || true)"
    if [[ "$status" -eq 0 ]] \
       && grep -Fq 'VSCODE_AB_RESPONSIVENESS stage=before_soak result=responsive' "$gui_log" \
       && grep -Fq 'VSCODE_AB_RESPONSIVENESS stage=after_soak result=responsive' "$gui_log" \
       && grep -Fq 'VSCODE_AB_SHUTDOWN_OK' "$gui_log" \
       && grep -Fq 'NEXAOS_REAL_APP_WINDOW_OK:' "$gui_log"; then
      echo 'STRICT_GUI_RESULT=PASS'
    else
      echo 'STRICT_GUI_RESULT=FAIL'
    fi
    if grep -Fq 'NEXAOS_TEST_ONLY_TEXT_SCALE_FACTOR=1.0' "$gui_log"; then
      echo 'PATCH_LOAD_CONFIRMED=YES'
    elif [[ "$arm" == "patched-getter" ]]; then
      echo 'PATCH_LOAD_CONFIRMED=NO'
    else
      echo 'PATCH_LOAD_CONFIRMED=NOT_APPLICABLE'
    fi
  } | tee -a "$result_file"
  WINEPREFIX="$prefix" timeout 15s wineserver -k >/dev/null 2>&1 || true
  WINEPREFIX="$prefix" timeout 15s wineserver -w >/dev/null 2>&1 || true
  return 0
}

# The workflow invokes one case per run so the disposable Wine container can
# swap the installed builtin between stock and patched application launches.
case "${NEXAOS_UI_AB_CASE:-all}" in
  baseline-minimal-electron) run_case baseline minimal-electron ;;
  patched-getter-minimal-electron) run_case patched-getter minimal-electron ;;
  baseline-vscode) run_case baseline vscode ;;
  patched-getter-vscode) run_case patched-getter vscode ;;
  all)
    run_case baseline minimal-electron
    run_case patched-getter minimal-electron
    run_case baseline vscode
    run_case patched-getter vscode
    ;;
  *)
    echo "Unknown NEXAOS_UI_AB_CASE: ${NEXAOS_UI_AB_CASE}" >&2
    exit 2
    ;;
esac

python3 - "$OUT" <<'PY'
from pathlib import Path
import sys
root=Path(sys.argv[1])
items=[]
for arm in ("baseline", "patched-getter"):
    for app in ("minimal-electron", "vscode"):
        p=root/f"{arm}-{app}"/"result.txt"
        fields={}
        if p.exists():
            for line in p.read_text(errors="replace").splitlines():
                if "=" in line:
                    k,v=line.split("=",1); fields[k]=v
        items.append((arm,app,fields))
with (root/"summary.txt").open("w") as f:
    f.write("TextScaleFactor getter A/B — strict GUI outcomes\n")
    for arm,app,fields in items:
        f.write(f"{arm:14s} {app:14s} GUI={fields.get('STRICT_GUI_RESULT','MISSING')} "
                f"getter_calls={fields.get('TEXT_SCALE_FACTOR_GETTER_CALLS','?')} "
                f"stack_overflows={fields.get('STACK_OVERFLOW_COUNT','?')} "
                f"patch_marker={fields.get('PATCH_MARKER_COUNT','?')} "
                f"patch_load={fields.get('PATCH_LOAD_CONFIRMED','?')}\n")
    base=next((x[2].get("STRICT_GUI_RESULT") for x in items if x[0]=="baseline" and x[1]=="minimal-electron"),None)
    patched=next((x[2].get("STRICT_GUI_RESULT") for x in items if x[0]=="patched-getter" and x[1]=="minimal-electron"),None)
    base_calls=next((x[2].get("TEXT_SCALE_FACTOR_GETTER_CALLS") for x in items if x[0]=="baseline" and x[1]=="minimal-electron"),None)
    patched_calls=next((x[2].get("TEXT_SCALE_FACTOR_GETTER_CALLS") for x in items if x[0]=="patched-getter" and x[1]=="minimal-electron"),None)
    patched_load=next((x[2].get("PATCH_LOAD_CONFIRMED") for x in items if x[0]=="patched-getter" and x[1]=="minimal-electron"),None)
    if base=="FAIL" and patched=="PASS" and patched_load=="YES": verdict="SUPPORTED: loaded getter-only test patch restored minimal Electron GUI"
    elif patched_load!="YES": verdict="INCONCLUSIVE: patched windows.ui.dll load was not confirmed"
    elif base=="FAIL" and patched=="FAIL" and base_calls and patched_calls and int(patched_calls) < int(base_calls): verdict="PARTIAL: getter-call storm reduced, but GUI remains failing"
    elif base=="FAIL" and patched=="FAIL": verdict="NOT SUPPORTED: loaded getter-only patch did not restore minimal Electron GUI"
    else: verdict="INCONCLUSIVE: baseline did not reproduce the prior failure"
    f.write(f"\nEXPERIMENT_VERDICT={verdict}\n")
print((root/"summary.txt").read_text())
PY

echo "TEXTSCALE_AB_CASE_COMPLETE=${NEXAOS_UI_AB_CASE:-all}"
