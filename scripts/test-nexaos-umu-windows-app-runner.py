#!/usr/bin/env python3
"""CI-only integration test of NexaOS WindowsAppRunner with pinned UMU/Proton.

The production Python runner, runtime manager, PE inspector, and Rust policy
engine are used unchanged. The test inventory intentionally exposes only the
verified UMU backend so this CI job exercises the UMU adapter specifically.
The pinned Proton path is injected by the test launcher at the final process
boundary because the production runner currently filters PROTONPATH.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
PYTHON_MODULES = ROOT / "desktop" / "nexaos-welcome"
FIXTURE_DIR = ROOT / "engine" / "windows-compat" / "tests" / "fixtures"
DRIVER_SOURCE = ROOT / "scripts" / "compatibility-tests" / "umu-app-runner-driver.c"

sys.path.insert(0, str(PYTHON_MODULES))

from nexaos_app_inspector import NexaAppInspector
from nexaos_compat_runtime import NexaCompatClient, SYSTEM_PATH
from nexaos_compat_launchers import wine_z_path_for_host_executable
from nexaos_prefix_manager import WinePrefix
from nexaos_runtime_manager import NexaRuntimeManager, RuntimeProvisionError
from nexaos_windows_apps import WindowsAppRegistry, WindowsAppRunner, WindowsAppError


PROTON_BUILD = "UMU-Proton-11.0-2e"
PROTON_PATH = (
    Path.home()
    / ".local" / "share" / "Steam" / "compatibilitytools.d"
    / f"{PROTON_BUILD}-x86_64"
)
EXPECTED_UMU_VERSION = "1.4.4-1"

VSCODE_VERSION = "1.150.0"
VSCODE_URL = (
    f"https://update.code.visualstudio.com/{VSCODE_VERSION}/"
    "win32-x64-archive/stable"
)
VSCODE_ARCHIVE_SHA256 = "8c9d11299e55e46248c344542a9aa0b4943297ff06665fed4c3033b1c6e30f01"
VSCODE_EXE_SHA256 = "5e7b5ef5514e5cbfe6011e374bc897f5f9afa7a6f4f05fadad9fc74036fc07f1"

NOTEPADPP_URL = (
    "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/"
    "download/v8.9.9.1/npp.8.9.9.1.Installer.x64.exe"
)
NOTEPADPP_SHA256 = "ce3267f5c4e7e42f847e00f4b20234da6150647203033cdde34a69593efc3152"

OPENTTD_URL = (
    "https://cdn.openttd.org/openttd-releases/15.3/"
    "openttd-15.3-windows-win64.zip"
)
OPENTTD_SHA256 = "61c0a6a43d81008c7ff4330fb56351bbf66a980cdad041f1d0e08b51f2eeb34c"
OPENGFX_URL = "https://cdn.openttd.org/opengfx-releases/8.0/opengfx-8.0-all.zip"
OPENGFX_SHA256 = "43a0c1dabf39cb865394f3a6cc36d4da5c10ecfaaf55652043104806810903be"

WINDOW_HELPER_MARKER = (
    "NEXAOS_REAL_APP_WINDOW_OK: verified application window was detected and closed cleanly"
)


class UbuntuNobleUmuRuntimeManager(NexaRuntimeManager):
    """Use the actual UMU and upstream-payload checks on the Ubuntu CI host.

    NexaOS's production package manifest targets Debian Trixie. This workflow
    runs on Ubuntu Noble to reuse its supported UMU .deb, so Debian-only APT
    package names are not a valid host readiness check here. Keep the same
    real UMU package identity and root-owned Wine Mono/VKD3D payload checks,
    while avoiding a misleading claim that Noble implements the Debian
    package inventory.
    """

    def ensure_all_components_ready(self):
        components = self.inspect_upstream_components()
        if not components.umu_available or components.umu_version != EXPECTED_UMU_VERSION:
            raise RuntimeProvisionError("The installed UMU launcher did not pass NexaOS package verification")
        if self.verified_umu_executable() is None:
            raise RuntimeProvisionError("NexaOS did not verify the UMU executable")
        return components


class UmuOnlyNexaCompatClient(NexaCompatClient):
    """Run the real Rust planner against a verified UMU-only CI inventory."""

    @classmethod
    def detect_runtime_inventory(
        cls,
        home: Path | None = None,
        system_path: str = SYSTEM_PATH,
        runtime_components=None,
        runtime_manager: NexaRuntimeManager | None = None,
    ) -> list[dict[str, object]]:
        manager = runtime_manager or NexaRuntimeManager()
        components = runtime_components or manager.inspect_upstream_components()
        verified_umu = manager.verified_umu_executable()
        if not components.umu_available or verified_umu is None:
            return []
        # This test uses non-D3D app profiles. Do not advertise DXVK/VKD3D
        # capabilities merely because their packages happen to be installed.
        return [{
            "kind": "umu_proton",
            "wine_d3d_available": True,
            "dxvk_available": False,
            "vkd3d_proton_available": False,
        }]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_checked(url: str, destination: Path, expected_sha256: str) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    command = [
        "/usr/bin/curl", "--fail", "--location", "--silent", "--show-error",
        "--retry", "3", "--retry-all-errors", "--connect-timeout", "20",
        "--max-time", "900", url, "--output", str(destination),
    ]
    result = subprocess.run(command, cwd=str(Path.home()), check=False)
    require(result.returncode == 0, f"Download failed: {url}")
    actual = sha256_file(destination)
    require(
        actual == expected_sha256,
        f"SHA-256 mismatch for {destination.name}: expected {expected_sha256}, got {actual}",
    )
    print(f"Verified {destination.name}: SHA-256 {actual}", flush=True)


def safe_extract_zip(archive: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        require(len(members) <= 50000, f"Archive contains too many entries: {archive.name}")
        total_size = sum(member.file_size for member in members)
        require(total_size <= 2 * 1024 * 1024 * 1024, f"Archive is too large: {archive.name}")
        for member in members:
            normalized = member.filename.replace("\\", "/")
            path = PurePosixPath(normalized)
            mode = (member.external_attr >> 16) & 0xFFFF
            require(
                not path.is_absolute()
                and not (path.parts and ":" in path.parts[0])
                and ".." not in path.parts
                and not stat.S_ISLNK(mode),
                f"Unsafe archive member rejected: {member.filename!r}",
            )
        corrupt = bundle.testzip()
        require(corrupt is None, f"Archive CRC verification failed: {corrupt}")
        bundle.extractall(destination)


def inspect_opengfx_tar(archive: Path) -> tuple[int, int]:
    """Validate the OpenGFX base-set tar without extracting untrusted members."""
    require(
        archive.is_file() and not archive.is_symlink() and archive.stat().st_size > 0,
        f"OpenGFX base-set archive is not a regular non-empty file: {archive}",
    )
    try:
        with tarfile.open(archive, mode="r:*") as bundle:
            members = bundle.getmembers()
            require(
                0 < len(members) <= 20000,
                f"OpenGFX tar has an invalid member count: {len(members)}",
            )
            total_size = 0
            seen_paths: set[str] = set()
            graphics_files: list[str] = []
            descriptor_files: list[str] = []
            for member in members:
                normalized = member.name.replace("\\", "/")
                member_path = PurePosixPath(normalized)
                require(
                    bool(normalized)
                    and not member_path.is_absolute()
                    and not (member_path.parts and ":" in member_path.parts[0])
                    and ".." not in member_path.parts
                    and "\x00" not in normalized,
                    f"Unsafe OpenGFX tar member rejected: {member.name!r}",
                )
                require(
                    member.isdir() or member.isfile(),
                    f"Unsupported OpenGFX tar member type rejected: {member.name!r}",
                )
                normalized_key = member_path.as_posix().casefold()
                require(
                    normalized_key not in seen_paths,
                    f"Duplicate OpenGFX tar member path rejected: {member.name!r}",
                )
                seen_paths.add(normalized_key)
                if not member.isfile():
                    continue
                require(
                    0 <= member.size <= 512 * 1024 * 1024,
                    f"OpenGFX tar member has an invalid size: {member.name!r}",
                )
                total_size += member.size
                require(
                    total_size <= 1024 * 1024 * 1024,
                    "OpenGFX tar exceeds the 1 GiB expanded-size limit",
                )
                suffix = member_path.suffix.casefold()
                if suffix == ".grf":
                    graphics_files.append(member.name)
                elif suffix == ".obg":
                    descriptor_files.append(member.name)
    except (OSError, tarfile.TarError) as error:
        raise RuntimeError(f"Could not inspect the official OpenGFX tar archive {archive.name}: {error}") from error

    require(
        len(graphics_files) == 6 and len(descriptor_files) == 1,
        "OpenGFX base-set tar must contain exactly six .grf files and one .obg "
        f"descriptor; found {len(graphics_files)} .grf and {len(descriptor_files)} .obg",
    )
    return len(graphics_files), len(descriptor_files)


def copy_tree_contents(source: Path, destination: Path) -> None:
    require(source.is_dir() and not source.is_symlink(), f"Expected application directory: {source}")
    destination.mkdir(parents=True, exist_ok=True)
    for child in source.iterdir():
        target = destination / child.name
        if child.is_dir() and not child.is_symlink():
            shutil.copytree(child, target, dirs_exist_ok=True, symlinks=False)
        elif child.is_file() and not child.is_symlink():
            shutil.copy2(child, target)


def build_driver(profile: int, name: str, output: Path) -> None:
    result = subprocess.run(
        [
            "/usr/bin/x86_64-w64-mingw32-gcc",
            "-static", "-O2", f"-DNEXAOS_APP_PROFILE={profile}",
            str(DRIVER_SOURCE), "-o", str(output),
        ],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    require(
        result.returncode == 0 and output.is_file() and output.stat().st_size > 0,
        f"Could not compile the fixed {name} driver:\n{result.stdout}",
    )
    print(f"Built {name} NexaOS WindowsAppRunner driver: {output}", flush=True)


def prepare_apps(
    windows_c_root: Path, work_dir: Path
) -> dict[str, Path]:
    applications_root = windows_c_root / "NexaOSCompat" / "real-apps"
    applications_root.mkdir(parents=True, exist_ok=True)
    (windows_c_root / "NexaOSCompat" / "vscode-smoke.txt").write_text(
        "NexaOS WindowsAppRunner / pinned UMU Proton GUI integration test.\n",
        encoding="utf-8",
    )
    (windows_c_root / "NexaOS-Compatibility-Smoke.txt").write_text(
        "NexaOS Notepad++ productivity application smoke test.\n",
        encoding="utf-8",
    )

    helper_source = FIXTURE_DIR / "real_app_window_smoke.c"
    helper = work_dir / "real-app-window-smoke-x64.exe"
    compiled = subprocess.run(
        [
            "/usr/bin/x86_64-w64-mingw32-gcc", "-static", "-O2",
            str(helper_source), "-o", str(helper),
        ],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    require(
        compiled.returncode == 0 and helper.is_file() and helper.stat().st_size > 0,
        f"Could not compile NexaOS's strict real-app GUI helper:\n{compiled.stdout}",
    )
    staged_helper = applications_root / helper.name
    shutil.copy2(helper, staged_helper)

    vscode_archive = work_dir / "vscode-win32-x64-stable.zip"
    download_checked(VSCODE_URL, vscode_archive, VSCODE_ARCHIVE_SHA256)
    vscode_extract = work_dir / "vscode-extract"
    safe_extract_zip(vscode_archive, vscode_extract)
    code_candidates = list(vscode_extract.rglob("Code.exe"))
    require(len(code_candidates) == 1, "Pinned VS Code archive must contain exactly one Code.exe")
    code_exe = code_candidates[0]
    require(
        sha256_file(code_exe) == VSCODE_EXE_SHA256,
        "Pinned VS Code Code.exe checksum does not match the expected executable",
    )
    manifest_candidates = list(vscode_extract.rglob("resources/app/package.json"))
    require(len(manifest_candidates) == 1, "VS Code application manifest is missing or ambiguous")
    manifest = json.loads(manifest_candidates[0].read_text(encoding="utf-8"))
    require(manifest.get("version") == VSCODE_VERSION, "VS Code package version mismatch")
    vscode_destination = applications_root / "vscode-stable-x64"
    copy_tree_contents(code_exe.parent, vscode_destination)
    require((vscode_destination / "Code.exe").is_file(), "VS Code staging failed")
    print(
        f"Staged VS Code {VSCODE_VERSION}; Code.exe SHA-256 {VSCODE_EXE_SHA256}",
        flush=True,
    )

    notepad_installer = work_dir / "npp.8.9.9.1.Installer.x64.exe"
    download_checked(NOTEPADPP_URL, notepad_installer, NOTEPADPP_SHA256)
    # The installer is launched later through WindowsAppRunner's own
    # command/environment/process boundary in main().


    openttd_archive = work_dir / "openttd-15.3-windows-win64.zip"
    opengfx_archive = work_dir / "opengfx-8.0-all.zip"
    download_checked(OPENTTD_URL, openttd_archive, OPENTTD_SHA256)
    download_checked(OPENGFX_URL, opengfx_archive, OPENGFX_SHA256)
    openttd_extract = work_dir / "openttd-extract"
    opengfx_extract = work_dir / "opengfx-extract"
    safe_extract_zip(openttd_archive, openttd_extract)
    safe_extract_zip(opengfx_archive, opengfx_extract)
    openttd_candidates = list(openttd_extract.rglob("openttd.exe"))
    require(len(openttd_candidates) == 1, "OpenTTD archive must contain exactly one openttd.exe")
    openttd_destination = applications_root / "openttd-x64"
    copy_tree_contents(openttd_candidates[0].parent, openttd_destination)
    require((openttd_destination / "openttd.exe").is_file(), "OpenTTD staging failed")
    baseset = openttd_destination / "baseset"
    baseset.mkdir(parents=True, exist_ok=True)
    # Official OpenGFX binary packages contain a .tar base-set bundle
    # inside the outer .zip. OpenTTD reads that tar directly from baseset/,
    # so inspect its entries without extracting untrusted tar members.
    opengfx_tar_candidates = sorted(
        item for item in opengfx_extract.rglob("*")
        if item.is_file()
        and not item.is_symlink()
        and item.suffix.casefold() == ".tar"
    )
    valid_opengfx_archives = []
    for candidate in opengfx_tar_candidates:
        grf_count, obg_count = inspect_opengfx_tar(candidate)
        valid_opengfx_archives.append((candidate, grf_count, obg_count))
    require(
        len(valid_opengfx_archives) == 1,
        "Expected exactly one verified OpenGFX base-set .tar in the checksum-pinned "
        f"OpenGFX 8.0 ZIP, found {len(valid_opengfx_archives)}",
    )
    opengfx_tar, grf_count, obg_count = valid_opengfx_archives[0]
    staged_opengfx_tar = baseset / opengfx_tar.name
    shutil.copy2(opengfx_tar, staged_opengfx_tar)
    require(
        staged_opengfx_tar.is_file()
        and sha256_file(staged_opengfx_tar) == sha256_file(opengfx_tar),
        "The verified OpenGFX base-set tar was not staged intact",
    )
    print(
        "Staged OpenTTD 15.3 with checksum-pinned OpenGFX 8.0 base-set tar "
        f"({grf_count} GRF files, {obg_count} OBG descriptor)",
        flush=True,
    )

    return {
        "helper": staged_helper,
        "vscode": vscode_destination / "Code.exe",
        "notepadpp_installer": notepad_installer,
        "openttd": openttd_destination / "openttd.exe",
    }


def stage_notepadpp_installation(windows_c_root: Path, result_dir: Path) -> Path:
    """Validate and stage the real Notepad++ output after WindowsAppRunner installs it."""
    notepad_destination = (
        windows_c_root / "NexaOSCompat" / "real-apps" / "notepadpp-x64"
    )
    installer_log = result_dir / "notepadpp-install.log"
    applications_root = windows_c_root / "NexaOSCompat" / "real-apps"
    require(
        notepad_destination.is_dir()
        and notepad_destination.resolve().is_relative_to(applications_root.resolve()),
        "Notepad++ install directory was not created inside the isolated prefix; "
        f"see {installer_log}",
    )
    candidates = sorted(
        item for item in notepad_destination.rglob("*")
        if item.is_file()
        and not item.is_symlink()
        and item.name.casefold() == "notepad++.exe"
    )
    require(
        len(candidates) == 1,
        "Notepad++ installer returned success but produced "
        f"{len(candidates)} candidate executables below {notepad_destination}; "
        f"see {installer_log}",
    )
    candidate = candidates[0]
    discovered_executable = candidate
    if candidate.parent != notepad_destination:
        copy_tree_contents(candidate.parent, notepad_destination)
        candidates = sorted(
            item for item in notepad_destination.iterdir()
            if item.is_file()
            and not item.is_symlink()
            and item.name.casefold() == "notepad++.exe"
        )
        require(
            len(candidates) == 1,
            "Notepad++ executable was not unambiguously staged in its fixed "
            f"application directory; see {installer_log}",
        )
        candidate = candidates[0]

    # Notepad++ may use lowercase notepad++.exe. The Linux CI filesystem is
    # case-sensitive, so normalize the discovered file to the driver's name.
    notepad_exe = notepad_destination / "Notepad++.exe"
    if candidate != notepad_exe:
        require(
            notepad_exe.exists() is False and notepad_exe.is_symlink() is False,
            "A conflicting Notepad++ executable already occupies the fixed path.",
        )
        candidate.rename(notepad_exe)

    require(
        notepad_exe.is_file()
        and notepad_exe.stat().st_size > 0
        and notepad_exe.resolve().is_relative_to(notepad_destination.resolve()),
        "Notepad++ executable was not safely staged at the fixed NexaOS app path; "
        f"see {installer_log}",
    )
    (result_dir / "notepadpp-install-location.txt").write_text(
        f"discovered_executable={discovered_executable}\n"
        f"staged_executable={notepad_exe}\n"
        f"sha256={sha256_file(notepad_exe)}\n",
        encoding="utf-8",
    )
    print(
        "Installed checksum-pinned Notepad++ 8.9.9.1 through WindowsAppRunner: "
        f"{notepad_exe}",
        flush=True,
    )
    return notepad_exe


def create_runtime_environment(home: Path) -> tuple[NexaRuntimeManager, UmuOnlyNexaCompatClient]:
    manager = UbuntuNobleUmuRuntimeManager()
    architecture = subprocess.run(
        ["/usr/bin/dpkg", "--print-architecture"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    foreign_architectures = subprocess.run(
        ["/usr/bin/dpkg", "--print-foreign-architectures"],
        check=True, capture_output=True, text=True,
    ).stdout.splitlines()
    require(architecture == "amd64", f"Expected amd64 CI host, got {architecture}")
    require("i386" in foreign_architectures, "The CI host lacks i386 package architecture")
    components = manager.inspect_upstream_components()
    require(components.umu_available, "UMU 1.4.4 is not verified")
    require(components.umu_version == EXPECTED_UMU_VERSION, f"Unexpected UMU package version: {components.umu_version}")
    require(PROTON_PATH.is_dir() and (PROTON_PATH / "proton").is_file(), "Pinned Proton 11 is missing")
    require((PROTON_PATH / "toolmanifest.vdf").is_file(), "Pinned Proton tool manifest is missing")
    require(
        shutil.which("umu-run", path=SYSTEM_PATH) == "/usr/bin/umu-run",
        "The fixed /usr/bin/umu-run executable is not discoverable",
    )
    print(
        "Verified UMU-specific NexaOS runtime components: "
        f"UMU={components.umu_version}, Proton={PROTON_BUILD}. "
        "Wine Mono/VKD3D are outside this Proton-only integration test.",
        flush=True,
    )
    return manager, UmuOnlyNexaCompatClient()


def profile_log_handles_path(profile_name: str, result_dir: Path) -> Path:
    return result_dir / "proton-logs" / profile_name / "runner-process-output.log"


def main() -> int:
    home = Path.home().resolve(strict=True)
    require(os.environ.get("DISPLAY"), "The isolated Xvfb display is not available")
    require(Path("/usr/lib/nexaos/nexa-inspect").is_file(), "Installed nexa-inspect helper is missing")
    require(Path("/usr/lib/nexaos/nexa-compat").is_file(), "Installed nexa-compat planner is missing")
    require(DRIVER_SOURCE.is_file(), "Fixed NexaOS application-runner driver source is missing")

    work_dir = home / "nexaos-smoke" / "app-runner-work"
    result_dir = home / "nexaos-smoke" / "app-runner-results"
    work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    result_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    work_dir.chmod(0o700)
    result_dir.chmod(0o700)

    manager, compatibility_client = create_runtime_environment(home)

    prefix_root = home / ".local" / "share" / "nexaos" / "compat" / "prefixes"
    prefix_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    prefix_root.chmod(0o700)
    prefix_path = prefix_root / "umu-app-runner-integration"
    require(not prefix_path.exists() and not prefix_path.is_symlink(), "The integration prefix already exists")
    prefix_path.mkdir(mode=0o700)
    prefix = WinePrefix(
        name="umu-app-runner-integration",
        architecture="win64",
        state="ready",
        path=prefix_path,
        created_at=datetime.now(timezone.utc).isoformat(),
    )

    runtime_log = result_dir / "runtime-initialization.log"

    def pinned_runtime_initializer(command, **kwargs):
        environment = dict(kwargs.get("env") or {})
        environment["PROTONPATH"] = str(PROTON_PATH)
        environment["UMU_RUNTIME_UPDATE"] = "0"
        environment["PROTON_USE_XALIA"] = "0"
        kwargs["env"] = environment
        kwargs["cwd"] = str(home)
        result = subprocess.run(command, **kwargs)
        runtime_log.write_text(
            f"command={command!r}\nreturncode={result.returncode}\n"
            f"stdout={result.stdout or ''}\nstderr={result.stderr or ''}\n",
            encoding="utf-8",
        )
        return result

    active_profile = {"name": "setup"}
    launch_records: list[dict[str, object]] = []
    launch_log_handles: dict[str, object] = {}

    def pinned_runtime_launcher(command, **kwargs):
        profile_name = active_profile["name"]
        profile_log_dir = result_dir / "proton-logs" / profile_name
        profile_log_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        environment = dict(kwargs.get("env") or {})
        # Test-only final-boundary instrumentation preserves the runner's
        # sanitized production environment while selecting the exact pinned tool.
        environment["PROTONPATH"] = str(PROTON_PATH)
        environment["UMU_RUNTIME_UPDATE"] = "0"
        environment["PROTON_USE_XALIA"] = "0"
        environment["PROTON_LOG"] = "1"
        environment["PROTON_LOG_DIR"] = str(profile_log_dir)
        environment["UMU_LOG"] = "1"
        # The existing strict GUI helper enables the extra VS Code A/B
        # responsiveness checkpoints only when this explicit test flag is set.
        # Pass it at the test-only final process boundary; production runner
        # environment filtering remains unchanged.
        if profile_name == "vscode":
            environment["NEXAOS_VSCODE_AB_DIAGNOSTICS"] = "1"
            environment["NEXAOS_VSCODE_AB_SOAK_SECONDS"] = "55"
            environment["NEXAOS_WINDOW_DIAGNOSTIC_HOLD_MS"] = "1000"
        require(environment.get("WINEPREFIX") == str(prefix_path), "Runner supplied an unexpected WINEPREFIX")
        require(environment.get("GAMEID") == "0", "Runner supplied an unexpected GAMEID")
        require(environment.get("PROTON_VERB") == "run", "Runner omitted PROTON_VERB=run")
        process_output = (result_dir / "proton-logs" / profile_name / "runner-process-output.log").open("wb", buffering=0)
        launch_log_handles[profile_name] = process_output
        launch_records.append({
            "profile": profile_name,
            "command": command,
            "cwd": kwargs.get("cwd"),
            "wineprefix": environment["WINEPREFIX"],
            "gameid": environment["GAMEID"],
            "proton_verb": environment["PROTON_VERB"],
            "protonpath": environment["PROTONPATH"],
            "vscode_ab_diagnostics": environment.get("NEXAOS_VSCODE_AB_DIAGNOSTICS"),
            "vscode_ab_soak_seconds": environment.get("NEXAOS_VSCODE_AB_SOAK_SECONDS"),
            "window_diagnostic_hold_ms": environment.get("NEXAOS_WINDOW_DIAGNOSTIC_HOLD_MS"),
            "log_dir": str(profile_log_dir),
            "process_output_log": str(profile_log_handles_path(profile_name, result_dir)),
        })
        kwargs["env"] = environment
        kwargs["stdout"] = process_output
        kwargs["stderr"] = subprocess.STDOUT
        try:
            return subprocess.Popen(command, **kwargs)
        except Exception:
            process_output.close()
            launch_log_handles.pop(profile_name, None)
            raise

    inspector = NexaAppInspector()
    runner = WindowsAppRunner(
        compatibility_client=compatibility_client,
        runtime_manager=manager,
        app_inspector=inspector,
        launcher=pinned_runtime_launcher,
        runtime_initializer=pinned_runtime_initializer,
    )

    runner.ensure_runtime_ready()
    umu = runner._resolve_umu()
    runner._prepare_umu_prefix(umu, prefix)

    if (prefix_path / "pfx" / "drive_c" / "windows" / "system32" / "cmd.exe").is_file():
        windows_c_root = prefix_path / "pfx" / "drive_c"
        prefix_layout = "umu_pfx_subdirectory"
    elif (prefix_path / "drive_c" / "windows" / "system32" / "cmd.exe").is_file():
        windows_c_root = prefix_path / "drive_c"
        prefix_layout = "direct_wineprefix"
    else:
        raise RuntimeError("WindowsAppRunner did not create a recognized Proton prefix layout")
    print(f"Initialized prefix through WindowsAppRunner: {prefix_layout}", flush=True)

    app_paths = prepare_apps(windows_c_root, work_dir)
    notepad_installer = app_paths.pop("notepadpp_installer")
    active_profile["name"] = "notepadpp-installer"
    installer_command = runner.build_umu_installer_command(
        runner._resolve_umu(), notepad_installer
    )
    installer_command.extend([
        "/S",
        r"/D=C:\NexaOSCompat\real-apps\notepadpp-x64",
    ])
    installer_environment = runner.build_umu_environment(
        prefix, install_directory=notepad_installer.parent
    )
    installer_process = runner._start(
        installer_command,
        prefix,
        working_directory=notepad_installer.parent,
        environment=installer_environment,
    )
    installer_timed_out = False
    try:
        installer_returncode = installer_process.wait(timeout=300)
    except subprocess.TimeoutExpired:
        installer_timed_out = True
        installer_process.terminate()
        try:
            installer_process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            installer_process.kill()
            installer_process.wait(timeout=10)
        installer_returncode = installer_process.returncode

    installer_output_handle = launch_log_handles.pop("notepadpp-installer", None)
    if installer_output_handle is not None:
        installer_output_handle.flush()
        installer_output_handle.close()
    installer_output_log = profile_log_handles_path("notepadpp-installer", result_dir)
    installer_output = (
        installer_output_log.read_text(encoding="utf-8", errors="replace")
        if installer_output_log.is_file()
        else ""
    )
    installer_log = result_dir / "notepadpp-install.log"
    installer_log.write_text(
        f"command={installer_command!r}\n"
        f"working_directory={notepad_installer.parent}\n"
        f"returncode={installer_returncode}\n"
        f"timed_out={installer_timed_out}\n"
        f"runner_output_log={installer_output_log}\n"
        f"output:\n{installer_output}\n",
        encoding="utf-8",
    )
    require(
        not installer_timed_out and installer_returncode == 0,
        "Pinned Notepad++ installer did not complete successfully through "
        f"WindowsAppRunner; see {installer_log}",
    )
    app_paths["notepadpp"] = stage_notepadpp_installation(windows_c_root, result_dir)
    driver_source_copy = work_dir / "umu-app-runner-driver.c"
    shutil.copy2(DRIVER_SOURCE, driver_source_copy)

    registry_root = home / ".local" / "share" / "nexaos" / "windows-apps-umu-runner"
    registry = WindowsAppRegistry(registry_root)

    profiles = (
        ("vscode", 1, "NexaOS Runner VS Code 1.150.0", "vscode"),
        ("notepadpp", 2, "NexaOS Runner Notepad++ 8.9.9.1", "notepadpp"),
        ("openttd", 3, "NexaOS Runner OpenTTD 15.3", "openttd"),
    )

    for profile_name, profile_id, display_name, app_key in profiles:
        driver = work_dir / f"{profile_name}-runner-driver.exe"
        build_driver(profile_id, profile_name, driver)
        application = registry.add_application(
            display_name,
            driver,
            prefix.name,
            prefix.architecture,
            anti_cheat="not_required",
        )
        hints = inspector.inspect(driver)
        require(hints.architecture == "x64", f"{profile_name} driver is not a 64-bit Windows executable")
        policy_plan = compatibility_client.plan_windows_workload(
            anti_cheat="not_required",
            graphics=hints.graphics_requirement,
            runtime_manager=manager,
        )
        require(
            policy_plan.status == "ready"
            and policy_plan.backend == "umu_proton"
            and policy_plan.launch_permitted,
            f"NexaCompat did not approve the fixed UMU integration profile {profile_name}: {policy_plan}",
        )
        print(
            f"Launching {display_name} through the real WindowsAppRunner "
            f"(plan={policy_plan.status}/{policy_plan.backend}, graphics={hints.graphics_requirement})",
            flush=True,
        )
        active_profile["name"] = profile_name
        process = runner.launch_application(application, prefix)
        try:
            return_code = process.wait(timeout=480)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
            raise RuntimeError(f"WindowsAppRunner timed out while launching {profile_name}")

        require(return_code == 0, f"WindowsAppRunner UMU process failed for {profile_name}: exit {return_code}")
        output_handle = launch_log_handles.pop(profile_name, None)
        if output_handle is not None:
            output_handle.flush()
            output_handle.close()
        profile_log_dir = result_dir / "proton-logs" / profile_name
        proton_logs = sorted(profile_log_dir.glob("steam-*.log"))
        runner_output_log = profile_log_handles_path(profile_name, result_dir)
        require(
            proton_logs or runner_output_log.is_file(),
            f"Neither Proton nor the runner produced an application log for {profile_name}",
        )
        combined_log_parts = []
        if runner_output_log.is_file():
            combined_log_parts.append(runner_output_log.read_text(encoding="utf-8", errors="replace"))
        combined_log_parts.extend(
            item.read_text(encoding="utf-8", errors="replace") for item in proton_logs
        )
        combined_log = "\n".join(combined_log_parts)
        required_markers = [WINDOW_HELPER_MARKER, f"NEXAOS_UMU_RUNNER_DRIVER_OK profile={profile_name}"]
        if profile_name == "vscode":
            required_markers.extend([
                "VSCODE_AB_RESPONSIVENESS stage=before_soak result=responsive",
                "VSCODE_AB_RESPONSIVENESS stage=after_soak result=responsive",
                "VSCODE_AB_SHUTDOWN_OK: visible editor closed cleanly",
            ])
        for marker in required_markers:
            require(marker in combined_log, f"{profile_name} Proton evidence is missing marker: {marker}")

        record = {
            "profile": profile_name,
            "display_name": display_name,
            "application_driver": str(driver),
            "driver_sha256": sha256_file(driver),
            "tested_application": app_key,
            "tested_application_path": str(app_paths[app_key]),
            "compatibility_plan": {
                "status": policy_plan.status,
                "backend": policy_plan.backend,
                "graphics": policy_plan.graphics,
                "launch_permitted": policy_plan.launch_permitted,
            },
            "pe_architecture": hints.architecture,
            "graphics_requirement": hints.graphics_requirement,
            "process_return_code": return_code,
            "proton_log_files": [str(item) for item in proton_logs],
            "required_markers": required_markers,
            "status": "PASS",
        }
        launch_records[-1]["result"] = record
        (result_dir / f"{profile_name}-result.json").write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(
            f"PASS: WindowsAppRunner -> pinned UMU/Proton -> {app_key} "
            "visible window, responsiveness (where applicable), and clean close",
            flush=True,
        )

    final = {
        "schema_version": 1,
        "commit_scope": "test_only_no_production_runtime_changes",
        "runtime": {
            "umu_version": EXPECTED_UMU_VERSION,
            "proton_build": PROTON_BUILD,
            "proton_path": str(PROTON_PATH),
            "prefix": str(prefix_path),
            "prefix_layout": prefix_layout,
        },
        "tested_profiles": [item[0] for item in profiles],
        "launches": launch_records,
        "result": "PASS",
    }
    (result_dir / "windows-app-runner-integration.json").write_text(
        json.dumps(final, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print("RESULT: WindowsAppRunner real-app integration passed for VS Code, Notepad++, and OpenTTD.", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"FAIL: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
        raise
