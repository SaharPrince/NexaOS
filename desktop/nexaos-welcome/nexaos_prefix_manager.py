#!/usr/bin/env python3
"""Manage NexaOS-owned Wine prefixes without launching user-provided applications."""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import stat
import subprocess
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Callable

from nexaos_runtime_manager import NexaRuntimeManager
from PyQt6.QtCore import QThread, pyqtSignal, Qt
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,47}\Z")
_ARCHITECTURES = ("win64", "win32")
_MARKER = ".nexaos-prefix.json"
_FORMAT_VERSION = 1
_SYSTEM_PATH = "/usr/bin:/bin"
_MAX_MARKER_BYTES = 4096
_WINEBOOT_TIMEOUT_SECONDS = 120
_WINE_MONO_INSTALL_TIMEOUT_SECONDS = 180
_DXVK_SETUP_TIMEOUT_SECONDS = 120
_VKD3D_REGISTRY_TIMEOUT_SECONDS = 20
_MAX_VKD3D_DLL_BYTES = 64 * 1024 * 1024
_ROOT_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


class PrefixManagerError(RuntimeError):
    """A safe, user-displayable Wine prefix management error."""


@dataclass(frozen=True)
class WinePrefix:
    name: str
    architecture: str
    state: str
    path: Path
    created_at: str


@dataclass(frozen=True)
class WinePrefixDiagnostics:
    name: str
    architecture: str
    state: str
    wine_version: str
    size_bytes: int
    scanned_entries: int
    scan_truncated: bool
    free_bytes: int


class WinePrefixManager:
    """Operate only on directories explicitly marked as NexaOS-managed.

    Prefix data lives under ~/.local/share/nexaos/wine-prefixes by default.
    All directory operations are relative to verified directory descriptors;
    prefix names are single safe path components, and symlinks are rejected.
    """

    def __init__(
        self,
        root: Path | None = None,
        wineboot_path: Path | None = None,
        wineserver_path: Path | None = None,
        wine_path: Path | None = None,
        winecfg_path: Path | None = None,
        runner: Callable | None = None,
        launcher: Callable | None = None,
        runtime_manager: NexaRuntimeManager | None = None,
    ) -> None:
        self._custom_root = Path(root) if root is not None else None
        self._wineboot_path = Path(wineboot_path) if wineboot_path is not None else None
        self._wineserver_path = Path(wineserver_path) if wineserver_path is not None else None
        self._wine_path = Path(wine_path) if wine_path is not None else None
        self._winecfg_path = Path(winecfg_path) if winecfg_path is not None else None
        self._runner = runner
        self._launcher = launcher or subprocess.Popen
        self._runtime_manager = runtime_manager or NexaRuntimeManager()

    @property
    def root_path(self) -> Path:
        if self._custom_root is not None:
            return self._custom_root.parent.resolve() / self._custom_root.name
        return Path.home().resolve() / ".local" / "share" / "nexaos" / "wine-prefixes"

    @staticmethod
    def validate_name(name: str) -> str:
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            raise PrefixManagerError(
                "Use 1–48 letters, numbers, dots, underscores, or hyphens. "
                "The name must start with a letter or number."
            )
        return name

    @staticmethod
    def _verify_directory(fd: int, *, private: bool) -> None:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise PrefixManagerError("A managed storage path is not a directory.")
        if info.st_uid != os.getuid():
            raise PrefixManagerError("A managed storage directory is not owned by this user.")
        if info.st_mode & 0o022:
            raise PrefixManagerError("A managed storage directory is writable by other users.")
        if private and stat.S_IMODE(info.st_mode) != 0o700:
            os.fchmod(fd, 0o700)

    @classmethod
    def _open_child_directory(
        cls, parent_fd: int, name: str, *, create: bool, private: bool
    ) -> int:
        if create:
            try:
                os.mkdir(name, 0o700, dir_fd=parent_fd)
            except FileExistsError:
                pass
        child_fd = os.open(name, _ROOT_FLAGS, dir_fd=parent_fd)
        try:
            cls._verify_directory(child_fd, private=private)
        except Exception:
            os.close(child_fd)
            raise
        return child_fd

    def _open_root(self, *, create: bool) -> tuple[int, Path]:
        """Open the managed root without following any path-component symlink."""
        if self._custom_root is not None:
            parent_path = self._custom_root.parent.resolve(strict=True)
            parent_fd = os.open(parent_path, _ROOT_FLAGS)
            try:
                self._verify_directory(parent_fd, private=False)
                root_fd = self._open_child_directory(
                    parent_fd, self._custom_root.name, create=create, private=True
                )
            finally:
                os.close(parent_fd)
            return root_fd, parent_path / self._custom_root.name

        home = Path.home().resolve(strict=True)
        current_fd = os.open(home, _ROOT_FLAGS)
        try:
            self._verify_directory(current_fd, private=False)
            for component, private in (
                (".local", False),
                ("share", False),
                ("nexaos", True),
                ("wine-prefixes", True),
            ):
                next_fd = self._open_child_directory(
                    current_fd, component, create=create, private=private
                )
                os.close(current_fd)
                current_fd = next_fd
            return current_fd, home / ".local" / "share" / "nexaos" / "wine-prefixes"
        except Exception:
            os.close(current_fd)
            raise

    @staticmethod
    def _open_prefix(root_fd: int, name: str) -> int:
        fd = os.open(name, _ROOT_FLAGS, dir_fd=root_fd)
        try:
            WinePrefixManager._verify_directory(fd, private=True)
        except Exception:
            os.close(fd)
            raise
        return fd

    @staticmethod
    def _read_marker(prefix_fd: int, expected_name: str) -> dict:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        marker_fd = os.open(_MARKER, flags, dir_fd=prefix_fd)
        try:
            info = os.fstat(marker_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise PrefixManagerError("The prefix ownership marker is not a trusted regular file.")
            if info.st_mode & 0o077 or info.st_size > _MAX_MARKER_BYTES:
                raise PrefixManagerError("The prefix ownership marker has unsafe permissions or size.")
            raw = os.read(marker_fd, _MAX_MARKER_BYTES + 1)
        finally:
            os.close(marker_fd)
        try:
            marker = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise PrefixManagerError("The prefix ownership marker is invalid.") from error
        if (
            not isinstance(marker, dict)
            or marker.get("format") != _FORMAT_VERSION
            or marker.get("managed_by") != "NexaOS"
            or marker.get("name") != expected_name
            or marker.get("architecture") not in _ARCHITECTURES
            or marker.get("state") not in ("initializing", "ready", "failed")
            or not isinstance(marker.get("created_at"), str)
        ):
            raise PrefixManagerError("This directory is not a valid NexaOS-managed Wine prefix.")
        return marker

    @staticmethod
    def _write_marker(prefix_fd: int, marker: dict) -> None:
        temporary = f".{_MARKER}.{uuid.uuid4().hex}.tmp"
        data = json.dumps(marker, sort_keys=True).encode("utf-8")
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(temporary, flags, 0o600, dir_fd=prefix_fd)
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.replace(
                temporary, _MARKER, src_dir_fd=prefix_fd, dst_dir_fd=prefix_fd
            )
            os.fsync(prefix_fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=prefix_fd)
            except FileNotFoundError:
                pass

    @staticmethod
    def _timestamp() -> str:
        return datetime.now(timezone.utc).isoformat()

    def _resolve_wineboot(self) -> Path:
        candidate = self._wineboot_path or Path("/usr/bin/wineboot")
        if not candidate.is_absolute() or not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise PrefixManagerError(
                "Wine is not installed correctly: the system wineboot command is unavailable."
            )
        return candidate

    def _resolve_winecfg(self) -> Path:
        candidates = (
            (self._winecfg_path,)
            if self._winecfg_path is not None
            else (Path("/usr/bin/winecfg"), Path("/usr/bin/winecfg-stable"))
        )
        for candidate in candidates:
            if candidate.is_absolute() and candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate
        raise PrefixManagerError(
            "Wine configuration is unavailable: the system winecfg tool is not installed."
        )

    def _resolve_wine(self) -> Path:
        candidate = self._wine_path or Path("/usr/bin/wine")
        if not candidate.is_absolute() or not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise PrefixManagerError(
                "Wine is not installed correctly: the system wine command is unavailable."
            )
        return candidate

    def _resolve_wineserver(self) -> Path:
        candidate = self._wineserver_path or Path("/usr/bin/wineserver")
        if not candidate.is_absolute() or not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise PrefixManagerError(
                "The system wineserver command is unavailable; the prefix was not changed."
            )
        return candidate

    @staticmethod
    def _wine_environment(prefix_path: Path, architecture: str | None = None) -> dict[str, str]:
        environment = {
            "HOME": str(Path.home()),
            "PATH": _SYSTEM_PATH,
            "WINEPREFIX": str(prefix_path),
            "WINEDEBUG": "-all",
        }
        if architecture is not None:
            environment["WINEARCH"] = architecture
        return environment

    def _run_bounded_process(
        self, command: list[str], *, prefix_path: Path,
        architecture: str | None, timeout: int,
    ):
        options = {
            "cwd": str(Path.home()),
            "env": self._wine_environment(prefix_path, architecture),
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "timeout": timeout,
            "close_fds": True,
            "start_new_session": True,
        }
        if self._runner is not None:
            return self._runner(command, check=False, **options)

        process = subprocess.Popen(command, **options)
        try:
            output, _ = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            # The child is the leader of a fresh session/process group. Kill the
            # group, not just wineboot/wineserver, before returning control to UI.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                process.kill()
            process.communicate()
            raise
        return SimpleNamespace(returncode=process.returncode, stdout=output or "")

    def _initialize(self, prefix_path: Path, architecture: str) -> None:
        wineboot = self._resolve_wineboot()
        try:
            result = self._run_bounded_process(
                [str(wineboot), "--init"],
                prefix_path=prefix_path,
                architecture=architecture,
                timeout=_WINEBOOT_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired as error:
            raise PrefixManagerError(
                "Wine prefix initialization timed out. The prefix is marked failed; "
                "reset or remove it before trying again."
            ) from error
        except OSError as error:
            raise PrefixManagerError(f"Could not start the system wineboot command: {error}") from error
        if result.returncode != 0:
            output = (result.stdout or "").strip()[-1200:]
            detail = f"\n\n{output}" if output else ""
            raise PrefixManagerError(
                f"Wine could not initialize this prefix (exit code {result.returncode}).{detail}"
            )

    def _install_wine_mono(self, prefix_path: Path, architecture: str) -> None:
        """Install the pinned shared Wine Mono runtime into a fresh prefix.

        The source MSI is accepted only when NexaRuntimeManager verifies its
        exact size/SHA-256 and root-owned, non-writable system path. Missing
        Mono is optional for native Win32 workloads; a corrupt staged MSI is
        never executed.
        """
        installer = self._runtime_manager.verified_wine_mono_payload()
        if installer is None:
            return
        wine = self._resolve_wine()
        try:
            result = self._run_bounded_process(
                [
                    str(wine),
                    "msiexec",
                    "/i",
                    str(installer),
                    "/qn",
                    "/norestart",
                ],
                prefix_path=prefix_path,
                architecture=architecture,
                timeout=_WINE_MONO_INSTALL_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired as error:
            raise PrefixManagerError(
                "Wine Mono installation timed out. The prefix is marked failed; "
                "repair or recreate it before installing Windows applications."
            ) from error
        except OSError as error:
            raise PrefixManagerError(f"Could not start the verified Wine Mono installer: {error}") from error
        if result.returncode != 0:
            output = (result.stdout or "").strip()[-1200:]
            detail = f"\n\n{output}" if output else ""
            raise PrefixManagerError(
                f"The pinned Wine Mono runtime could not be installed (exit code {result.returncode}).{detail}"
            )

    @staticmethod
    def _verify_prefix_component_directory(path: Path) -> None:
        """Require a real per-user directory before placing runtime DLLs in it."""
        try:
            info = path.lstat()
        except OSError as error:
            raise PrefixManagerError(f"Required Wine prefix directory is unavailable: {path}") from error
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o022
        ):
            raise PrefixManagerError(
                f"Refusing to modify a symlinked, non-directory, or shared-writable Wine path: {path}"
            )

    @staticmethod
    def _write_atomic_runtime_file(destination: Path, payload: bytes, token: str) -> Path:
        temporary = destination.parent / f".{destination.name}.nexaos-{token}.tmp"
        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(temporary, flags, 0o600)
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write while staging a runtime DLL")
                view = view[written:]
            os.fchmod(fd, 0o644)
            os.fsync(fd)
        except Exception:
            os.close(fd)
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
            raise
        else:
            os.close(fd)
        return temporary

    def _install_vkd3d_proton(
        self,
        prefix_path: Path,
        architecture: str,
        runtime_directory: Path,
    ) -> str:
        """Stage architecture-correct VKD3D DLLs and verify native Wine overrides.

        Existing prefix files (including symlinks) are moved into a private,
        prefix-local backup directory before replacement. Any failure restores
        every already-replaced target. Backups are retained for later recovery.
        """
        windows_root = prefix_path / "drive_c" / "windows"
        system32 = windows_root / "system32"
        syswow64 = windows_root / "syswow64"
        self._verify_prefix_component_directory(prefix_path)
        self._verify_prefix_component_directory(prefix_path / "drive_c")
        self._verify_prefix_component_directory(windows_root)
        self._verify_prefix_component_directory(system32)
        mappings = [("x86", system32)]
        if architecture == "win64":
            self._verify_prefix_component_directory(syswow64)
            mappings = [("x64", system32), ("x86", syswow64)]

        payloads: list[tuple[Path, Path]] = []
        for source_arch, destination_directory in mappings:
            for dll in ("d3d12.dll", "d3d12core.dll"):
                source = runtime_directory / source_arch / dll
                try:
                    source_info = source.lstat()
                except OSError as error:
                    raise PrefixManagerError(f"Verified VKD3D-Proton payload is missing: {source}") from error
                if (
                    stat.S_ISLNK(source_info.st_mode)
                    or not stat.S_ISREG(source_info.st_mode)
                    or source_info.st_mode & 0o022
                    or source_info.st_size <= 0
                    or source_info.st_size > _MAX_VKD3D_DLL_BYTES
                ):
                    raise PrefixManagerError(f"VKD3D-Proton source DLL has unsafe metadata: {source}")
                payloads.append((source, destination_directory / dll))

        token = uuid.uuid4().hex
        backup_root = prefix_path / ".nexaos-runtime-backups"
        backup_directory = backup_root / f"vkd3d-proton-3.2-{token}"
        backup_root.mkdir(mode=0o700, exist_ok=True)
        self._verify_prefix_component_directory(backup_root)
        backup_directory.mkdir(mode=0o700)
        self._verify_prefix_component_directory(backup_directory)

        staged: list[tuple[Path, Path, Path | None]] = []
        committed: list[tuple[Path, Path | None]] = []
        try:
            for index, (source, destination) in enumerate(payloads):
                source_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                source_fd = os.open(source, source_flags)
                with os.fdopen(source_fd, "rb") as handle:
                    source_info = os.fstat(handle.fileno())
                    if (
                        not stat.S_ISREG(source_info.st_mode)
                        or source_info.st_uid != 0
                        or source_info.st_size > _MAX_VKD3D_DLL_BYTES
                    ):
                        raise PrefixManagerError(f"VKD3D-Proton source changed during installation: {source}")
                    payload = handle.read(_MAX_VKD3D_DLL_BYTES + 1)
                if not payload or len(payload) != source_info.st_size:
                    raise PrefixManagerError(f"VKD3D-Proton source could not be read completely: {source}")

                temporary = self._write_atomic_runtime_file(destination, payload, token)
                backup: Path | None = None
                try:
                    destination_info = destination.lstat()
                except FileNotFoundError:
                    destination_info = None
                if destination_info is not None:
                    if not (stat.S_ISREG(destination_info.st_mode) or stat.S_ISLNK(destination_info.st_mode)):
                        temporary.unlink(missing_ok=True)
                        raise PrefixManagerError(
                            f"Refusing to replace a non-file Wine runtime target: {destination}"
                        )
                    backup = backup_directory / f"{index}-{destination.name}"
                    os.replace(destination, backup)
                staged.append((temporary, destination, backup))

            for temporary, destination, backup in staged:
                os.replace(temporary, destination)
                committed.append((destination, backup))
                installed_info = destination.lstat()
                if (
                    stat.S_ISLNK(installed_info.st_mode)
                    or not stat.S_ISREG(installed_info.st_mode)
                    or installed_info.st_size <= 0
                ):
                    raise PrefixManagerError(f"VKD3D-Proton DLL installation did not verify: {destination}")

            wine = self._resolve_wine()
            for dll in ("d3d12", "d3d12core"):
                result = self._run_bounded_process(
                    [
                        str(wine), "reg", "add", r"HKCU\Software\Wine\DllOverrides",
                        "/v", dll, "/d", "native", "/f",
                    ],
                    prefix_path=prefix_path,
                    architecture=architecture,
                    timeout=_VKD3D_REGISTRY_TIMEOUT_SECONDS,
                )
                if result.returncode != 0:
                    raise PrefixManagerError(
                        f"Could not enable the native VKD3D-Proton {dll} override."
                    )
                query = self._run_bounded_process(
                    [
                        str(wine), "reg", "query", r"HKCU\Software\Wine\DllOverrides",
                        "/v", dll,
                    ],
                    prefix_path=prefix_path,
                    architecture=architecture,
                    timeout=_VKD3D_REGISTRY_TIMEOUT_SECONDS,
                )
                if (
                    query.returncode != 0
                    or not re.search(
                        rf"(?im)^\s*{re.escape(dll)}\s+REG_SZ\s+native\s*$",
                        query.stdout or "",
                    )
                ):
                    raise PrefixManagerError(
                        f"The native VKD3D-Proton {dll} override could not be verified."
                    )
        except Exception as error:
            # Remove pending temporary files and restore all replaced prefix files.
            committed_destinations = {destination for destination, _ in committed}
            for temporary, destination, backup in reversed(staged):
                try:
                    try:
                        temporary.unlink()
                    except FileNotFoundError:
                        pass
                    backup_exists = (
                        backup is not None and (backup.exists() or backup.is_symlink())
                    )
                    if backup_exists:
                        if destination.exists() or destination.is_symlink():
                            destination.unlink()
                        os.replace(backup, destination)
                    elif destination in committed_destinations and (
                        destination.exists() or destination.is_symlink()
                    ):
                        destination.unlink()
                except OSError:
                    # The prefix remains marked failed by create(); never claim ready
                    # when the rollback itself encounters an operating-system error.
                    pass
            if isinstance(error, PrefixManagerError):
                raise
            raise PrefixManagerError(f"Could not configure VKD3D-Proton for this prefix: {error}") from error

        return str(backup_directory.relative_to(prefix_path))

    def _configure_graphics_runtime(self, prefix_path: Path, architecture: str) -> dict[str, str]:
        """Automatically enable verified graphics components for a new prefix."""
        graphics = {
            "direct3d9_to11": "wined3d",
            "direct3d12": "unavailable",
            "reason": "DXVK prerequisites have not been verified",
        }
        host_supports_dxvk = getattr(self._runtime_manager, "host_supports_dxvk", None)
        resolve_dxvk = getattr(self._runtime_manager, "verified_dxvk_setup_executable", None)
        if not callable(host_supports_dxvk) or not callable(resolve_dxvk):
            return graphics
        if not host_supports_dxvk():
            graphics["reason"] = "No verified Vulkan 1.3+ device and packaged DXVK setup tool"
            return graphics
        dxvk_setup = resolve_dxvk()
        if dxvk_setup is None:
            graphics["reason"] = "DXVK setup tool or required packages are unavailable"
            return graphics

        result = self._run_bounded_process(
            [str(dxvk_setup), "install"],
            prefix_path=prefix_path,
            architecture=architecture,
            timeout=_DXVK_SETUP_TIMEOUT_SECONDS,
        )
        if result.returncode != 0:
            output = (result.stdout or "").strip()[-1200:]
            detail = f"\n\n{output}" if output else ""
            raise PrefixManagerError(
                f"DXVK could not be installed into the new prefix (exit code {result.returncode}).{detail}"
            )
        graphics["direct3d9_to11"] = "dxvk"
        graphics["reason"] = "DXVK installed and host Vulkan capability verified"

        resolve_vkd3d = getattr(self._runtime_manager, "verified_vkd3d_proton_payload", None)
        vkd3d_directory = resolve_vkd3d() if callable(resolve_vkd3d) else None
        if vkd3d_directory is None:
            return graphics
        backup = self._install_vkd3d_proton(prefix_path, architecture, Path(vkd3d_directory))
        graphics["direct3d12"] = "vkd3d-proton-3.2"
        graphics["vkd3d_backup"] = backup
        return graphics

    def verify_graphics_runtime(self, name: str, requirement: str) -> None:
        """Verify that one managed prefix actually contains its selected graphics path.

        System-level DLL availability is not enough: the new prefix setup must
        have completed for this particular prefix. The method is read-only and
        fails with a repair instruction when the prefix predates that setup.
        """
        name = self.validate_name(name)
        if requirement == "none":
            return
        if requirement not in ("direct3d8_to11", "direct3d9_to11", "direct3d12"):
            raise PrefixManagerError("The requested graphics requirement is not supported.")

        selected = next((item for item in self.list_prefixes() if item.name == name), None)
        if selected is None:
            raise PrefixManagerError("That is not a valid NexaOS-managed Wine prefix.")
        if selected.state != "ready":
            raise PrefixManagerError("The Wine prefix is not ready. Repair it before launching.")

        root_fd, root_path = self._open_root(create=False)
        prefix_fd = None
        try:
            prefix_fd = self._open_prefix(root_fd, name)
            marker = self._read_marker(prefix_fd, name)
            if (
                marker.get("state") != "ready"
                or marker.get("architecture") != selected.architecture
            ):
                raise PrefixManagerError("The Wine prefix metadata changed; repair it before launching.")
            graphics = marker.get("graphics")
            if not isinstance(graphics, dict):
                raise PrefixManagerError(
                    "This prefix has no verified graphics setup record. Use Repair before launching this program."
                )

            direct3d9 = graphics.get("direct3d9_to11")
            if requirement in ("direct3d8_to11", "direct3d9_to11") and direct3d9 == "wined3d":
                return
            if requirement in ("direct3d8_to11", "direct3d9_to11") and direct3d9 != "dxvk":
                raise PrefixManagerError(
                    "DXVK/WineD3D was not configured in this prefix. Use Repair before launching."
                )

            prefix_path = root_path / name
            windows_root = prefix_path / "drive_c" / "windows"
            system32 = windows_root / "system32"
            self._verify_prefix_component_directory(prefix_path)
            self._verify_prefix_component_directory(prefix_path / "drive_c")
            self._verify_prefix_component_directory(windows_root)
            self._verify_prefix_component_directory(system32)
            mappings = [system32]
            if selected.architecture == "win64":
                syswow64 = windows_root / "syswow64"
                self._verify_prefix_component_directory(syswow64)
                mappings.append(syswow64)

            def verify_dlls(directories: list[Path], names: tuple[str, ...]) -> None:
                for directory in directories:
                    for dll_name in names:
                        payload = directory / dll_name
                        try:
                            info = payload.lstat()
                        except OSError as error:
                            raise PrefixManagerError(
                                f"The prefix is missing {dll_name}. Use Repair to configure its graphics runtime."
                            ) from error
                        if (
                            not stat.S_ISREG(info.st_mode)
                            or stat.S_ISLNK(info.st_mode)
                            or info.st_uid != os.getuid()
                            or info.st_mode & 0o022
                            or info.st_size <= 0
                        ):
                            raise PrefixManagerError(
                                f"The prefix graphics file {dll_name} is missing or unsafe. Use Repair before launching."
                            )

            if requirement == "direct3d8_to11":
                # DXVK's D3D8 implementation depends on its D3D9 component.
                verify_dlls(mappings, ("d3d8.dll", "d3d9.dll"))
                return
            if requirement == "direct3d9_to11":
                verify_dlls(mappings, ("d3d9.dll", "d3d11.dll", "dxgi.dll"))
                return

            # VKD3D-Proton shares DXGI with DXVK in this prefix integration.
            if direct3d9 != "dxvk" or graphics.get("direct3d12") != "vkd3d-proton-3.2":
                raise PrefixManagerError(
                    "VKD3D-Proton and its shared DXGI path are not configured in this prefix. "
                    "Use Repair before launching."
                )
            verify_dlls(mappings, ("dxgi.dll", "d3d12.dll", "d3d12core.dll"))
        finally:
            if prefix_fd is not None:
                os.close(prefix_fd)
            os.close(root_fd)

    def _stop_prefix_server(self, prefix_path: Path) -> None:
        wineserver = self._resolve_wineserver()
        try:
            result = self._run_bounded_process(
                [str(wineserver), "-k"],
                prefix_path=prefix_path,
                architecture=None,
                timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise PrefixManagerError(
                f"Could not safely stop Wine processes for this prefix: {error}"
            ) from error
        if result.returncode != 0:
            output = (result.stdout or "").strip()[-800:]
            detail = f"\n\n{output}" if output else ""
            raise PrefixManagerError(
                f"Wine refused to stop the processes for this prefix.{detail}"
            )

    def create(self, name: str, architecture: str = "win64") -> WinePrefix:
        name = self.validate_name(name)
        if architecture not in _ARCHITECTURES:
            raise PrefixManagerError("Choose either a 64-bit (win64) or 32-bit (win32) prefix.")
        self._resolve_wineboot()
        root_fd, root_path = self._open_root(create=True)
        prefix_fd = None
        created_at = self._timestamp()
        try:
            try:
                os.mkdir(name, 0o700, dir_fd=root_fd)
            except FileExistsError as error:
                raise PrefixManagerError(
                    "A file or directory with that name already exists. Choose another name."
                ) from error
            prefix_fd = self._open_prefix(root_fd, name)
            marker = {
                "format": _FORMAT_VERSION,
                "managed_by": "NexaOS",
                "name": name,
                "architecture": architecture,
                "state": "initializing",
                "created_at": created_at,
                "updated_at": self._timestamp(),
            }
            self._write_marker(prefix_fd, marker)
            try:
                self._initialize(root_path / name, architecture)
                self._install_wine_mono(root_path / name, architecture)
                marker["graphics"] = self._configure_graphics_runtime(root_path / name, architecture)
            except PrefixManagerError:
                marker["state"] = "failed"
                marker["updated_at"] = self._timestamp()
                self._write_marker(prefix_fd, marker)
                raise
            marker["state"] = "ready"
            marker["updated_at"] = self._timestamp()
            self._write_marker(prefix_fd, marker)
            return WinePrefix(name, architecture, "ready", root_path / name, created_at)
        finally:
            if prefix_fd is not None:
                os.close(prefix_fd)
            os.close(root_fd)

    def list_prefixes(self) -> tuple[WinePrefix, ...]:
        try:
            root_fd, root_path = self._open_root(create=False)
        except FileNotFoundError:
            return ()
        prefixes: list[WinePrefix] = []
        try:
            for name in sorted(os.listdir(root_fd), key=str.casefold):
                if not _NAME_RE.fullmatch(name):
                    continue
                try:
                    prefix_fd = self._open_prefix(root_fd, name)
                except (OSError, PrefixManagerError):
                    continue
                try:
                    try:
                        marker = self._read_marker(prefix_fd, name)
                    except (OSError, PrefixManagerError):
                        continue
                    prefixes.append(
                        WinePrefix(
                            name=name,
                            architecture=marker["architecture"],
                            state=marker["state"],
                            path=root_path / name,
                            created_at=marker["created_at"],
                        )
                    )
                finally:
                    os.close(prefix_fd)
        finally:
            os.close(root_fd)
        return tuple(prefixes)

    @staticmethod
    def _measure_prefix(path: Path, *, max_entries: int = 100_000, max_depth: int = 64) -> tuple[int, int, bool]:
        """Measure regular files without following symlinks or unbounded traversal."""
        total_bytes = 0
        scanned = 0
        truncated = False
        pending: list[tuple[Path, int]] = [(path, 0)]
        while pending:
            directory, depth = pending.pop()
            try:
                with os.scandir(directory) as entries:
                    for entry in entries:
                        scanned += 1
                        if scanned > max_entries:
                            return total_bytes, max_entries, True
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except FileNotFoundError:
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            if depth >= max_depth:
                                truncated = True
                            else:
                                pending.append((Path(entry.path), depth + 1))
                        elif stat.S_ISREG(info.st_mode):
                            total_bytes += info.st_size
            except (PermissionError, FileNotFoundError, NotADirectoryError):
                truncated = True
        return total_bytes, scanned, truncated

    def inspect(self, name: str) -> WinePrefixDiagnostics:
        """Return bounded, read-only diagnostics for one managed prefix."""
        name = self.validate_name(name)
        selected = next((item for item in self.list_prefixes() if item.name == name), None)
        if selected is None:
            raise PrefixManagerError("That is not a valid NexaOS-managed Wine prefix.")
        try:
            size_bytes, scanned_entries, scan_truncated = self._measure_prefix(selected.path)
        except OSError as error:
            raise PrefixManagerError(f"Could not inspect the managed prefix: {error}") from error

        wine_version = "Unavailable"
        try:
            wine = self._resolve_wine()
            result = self._run_bounded_process(
                [str(wine), "--version"],
                prefix_path=selected.path,
                architecture=selected.architecture,
                timeout=10,
            )
            output = (result.stdout or "").strip()
            if result.returncode == 0 and output and len(output) <= 160:
                wine_version = output.splitlines()[0]
        except (OSError, subprocess.TimeoutExpired, PrefixManagerError):
            pass

        try:
            free_bytes = shutil.disk_usage(selected.path).free
        except OSError as error:
            raise PrefixManagerError(f"Could not inspect available storage: {error}") from error
        return WinePrefixDiagnostics(
            name=selected.name,
            architecture=selected.architecture,
            state=selected.state,
            wine_version=wine_version,
            size_bytes=size_bytes,
            scanned_entries=scanned_entries,
            scan_truncated=scan_truncated,
            free_bytes=free_bytes,
        )

    def repair(self, name: str) -> WinePrefix:
        """Safely update the Wine-managed system files of an owned prefix."""
        name = self.validate_name(name)
        selected = next((item for item in self.list_prefixes() if item.name == name), None)
        if selected is None:
            raise PrefixManagerError("That is not a valid NexaOS-managed Wine prefix.")

        # Stop only the wineserver scoped to this prefix before changing its files.
        self._stop_prefix_server(selected.path)
        root_fd, root_path = self._open_root(create=False)
        prefix_fd = None
        try:
            prefix_fd = self._open_prefix(root_fd, name)
            marker = self._read_marker(prefix_fd, name)
            marker["state"] = "initializing"
            marker["updated_at"] = self._timestamp()
            self._write_marker(prefix_fd, marker)
            try:
                try:
                    wineboot = self._resolve_wineboot()
                    result = self._run_bounded_process(
                        [str(wineboot), "--update"],
                        prefix_path=root_path / name,
                        architecture=selected.architecture,
                        timeout=_WINEBOOT_TIMEOUT_SECONDS,
                    )
                except subprocess.TimeoutExpired as error:
                    raise PrefixManagerError(
                        "Wine prefix repair timed out. The prefix is marked failed; "
                        "reset or remove it before trying again."
                    ) from error
                except OSError as error:
                    raise PrefixManagerError(f"Could not start the system wineboot command: {error}") from error
                if result.returncode != 0:
                    output = (result.stdout or "").strip()[-1200:]
                    detail = f"\n\n{output}" if output else ""
                    raise PrefixManagerError(
                        f"Wine could not repair this prefix (exit code {result.returncode}).{detail}"
                    )
                marker["graphics"] = self._configure_graphics_runtime(
                    root_path / name, selected.architecture
                )
            except PrefixManagerError:
                marker["state"] = "failed"
                marker["updated_at"] = self._timestamp()
                self._write_marker(prefix_fd, marker)
                raise
            marker["state"] = "ready"
            marker["updated_at"] = self._timestamp()
            self._write_marker(prefix_fd, marker)
            return WinePrefix(name, selected.architecture, "ready", root_path / name, selected.created_at)
        finally:
            if prefix_fd is not None:
                os.close(prefix_fd)
            os.close(root_fd)

    def open_configuration(self, name: str) -> None:
        """Open the packaged Wine configuration UI for one ready NexaOS prefix."""
        name = self.validate_name(name)
        selected = next((item for item in self.list_prefixes() if item.name == name), None)
        if selected is None:
            raise PrefixManagerError("That is not a valid NexaOS-managed Wine prefix.")
        if selected.state != "ready":
            raise PrefixManagerError(
                "This prefix is not ready. Repair or reset it before opening Wine configuration."
            )

        winecfg = self._resolve_winecfg()
        environment = self._wine_environment(selected.path, selected.architecture)
        # Winecfg needs the active desktop session to display its configuration tabs.
        # Pass only the display/session variables it needs, not the entire desktop environment.
        for key in (
            "DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS", "XDG_SESSION_TYPE", "PULSE_SERVER",
            "LANG", "LC_ALL", "LC_MESSAGES",
        ):
            value = os.environ.get(key)
            if value:
                environment[key] = value
        if not environment.get("DISPLAY"):
            raise PrefixManagerError(
                "No graphical display is available. Open Wine configuration from the NexaOS desktop session."
            )

        try:
            self._launcher(
                [str(winecfg)],
                cwd=str(Path.home()),
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as error:
            raise PrefixManagerError(f"Could not open Wine configuration: {error}") from error

    def _remove_directory(self, name: str) -> None:
        root_fd, _ = self._open_root(create=False)
        try:
            prefix_fd = self._open_prefix(root_fd, name)
            try:
                self._read_marker(prefix_fd, name)
            finally:
                os.close(prefix_fd)
            shutil.rmtree(name, dir_fd=root_fd)
        except FileNotFoundError as error:
            raise PrefixManagerError("That managed prefix no longer exists.") from error
        finally:
            os.close(root_fd)

    def reset(self, name: str) -> WinePrefix:
        name = self.validate_name(name)
        selected = next((item for item in self.list_prefixes() if item.name == name), None)
        if selected is None:
            raise PrefixManagerError("That is not a valid NexaOS-managed Wine prefix.")
        self._stop_prefix_server(selected.path)
        self._remove_directory(name)
        return self.create(name, selected.architecture)

    def remove(self, name: str) -> None:
        name = self.validate_name(name)
        selected = next((item for item in self.list_prefixes() if item.name == name), None)
        if selected is None:
            raise PrefixManagerError("That is not a valid NexaOS-managed Wine prefix.")
        self._stop_prefix_server(selected.path)
        self._remove_directory(name)


class _PrefixOperationWorker(QThread):
    succeeded = pyqtSignal(str)
    failed = pyqtSignal(str)

    def __init__(self, operation: Callable[[], str]) -> None:
        super().__init__()
        self.operation = operation

    def run(self) -> None:
        try:
            result = self.operation()
        except Exception as error:
            self.failed.emit(str(error))
        else:
            self.succeeded.emit(result)


class WinePrefixDialog(QDialog):
    """Graphical manager for NexaOS-owned prefixes used by the Windows Apps manager."""

    def __init__(self, parent=None, manager: WinePrefixManager | None = None) -> None:
        super().__init__(parent)
        self.manager = manager or WinePrefixManager()
        self._worker: _PrefixOperationWorker | None = None
        self.setWindowTitle("Wine Prefix Manager")
        self.setMinimumSize(720, 430)
        layout = QVBoxLayout(self)

        heading = QLabel("Wine Prefix Manager")
        heading.setStyleSheet("font-size: 22px; font-weight: 700;")
        layout.addWidget(heading)

        explanation = QLabel(
            "Create separate Wine configurations for different applications. "
            "Prefixes separate Windows settings and application data, but are not "
            "security sandboxes. Registered apps run with your normal user permissions."
        )
        explanation.setWordWrap(True)
        layout.addWidget(explanation)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(("Prefix", "Architecture", "Status"))
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSortingEnabled(False)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.selectionModel().selectionChanged.connect(self._selection_changed)
        self.table.verticalHeader().setVisible(False)
        layout.addWidget(self.table)

        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        actions = QHBoxLayout()
        self.create_button = QPushButton("Create")
        self.reset_button = QPushButton("Reset")
        self.repair_button = QPushButton("Repair")
        self.remove_button = QPushButton("Remove")
        self.details_button = QPushButton("Details")
        self.configure_button = QPushButton("Configure")
        self.refresh_button = QPushButton("Refresh")
        self.close_button = QPushButton("Close")
        self.create_button.clicked.connect(self.create_prefix)
        self.reset_button.clicked.connect(self.reset_prefix)
        self.repair_button.clicked.connect(self.repair_prefix)
        self.remove_button.clicked.connect(self.remove_prefix)
        self.details_button.clicked.connect(self.inspect_prefix)
        self.configure_button.clicked.connect(self.configure_prefix)
        self.refresh_button.clicked.connect(self.refresh)
        self.close_button.clicked.connect(self.accept)
        for button in (
            self.create_button, self.reset_button, self.repair_button, self.remove_button,
            self.details_button, self.configure_button, self.refresh_button, self.close_button,
        ):
            actions.addWidget(button)
        layout.addLayout(actions)
        self.refresh()

    def _selected_name(self) -> str | None:
        row = self.table.currentRow()
        if row < 0:
            return None
        item = self.table.item(row, 0)
        return str(item.data(Qt.ItemDataRole.UserRole)) if item else None

    def refresh(self) -> None:
        prefixes = self.manager.list_prefixes()
        self.table.setRowCount(len(prefixes))
        for row, prefix in enumerate(prefixes):
            name_item = QTableWidgetItem(prefix.name)
            name_item.setData(Qt.ItemDataRole.UserRole, prefix.name)
            self.table.setItem(row, 0, name_item)
            self.table.setItem(row, 1, QTableWidgetItem(prefix.architecture))
            self.table.setItem(row, 2, QTableWidgetItem(prefix.state))
        self.status_label.setText(
            f"{len(prefixes)} managed prefix(es) in {self.manager.root_path}"
            if prefixes else f"No NexaOS-managed prefixes yet. Storage: {self.manager.root_path}"
        )
        self._selection_changed()

    def _selection_changed(self, *_args) -> None:
        selected = self._selected_name() is not None and self._worker is None
        self.reset_button.setEnabled(selected)
        self.repair_button.setEnabled(selected)
        self.remove_button.setEnabled(selected)
        self.details_button.setEnabled(selected)
        row = self.table.currentRow()
        state_item = self.table.item(row, 2) if row >= 0 else None
        self.configure_button.setEnabled(selected and state_item is not None and state_item.text() == "ready")

    def _set_busy(self, busy: bool) -> None:
        for button in (
            self.create_button, self.reset_button, self.repair_button, self.remove_button,
            self.details_button, self.configure_button, self.refresh_button, self.close_button,
        ):
            button.setEnabled(not busy)
        if busy:
            self.status_label.setText("Working with the selected Wine prefix…")

    def closeEvent(self, event) -> None:
        if self._worker is not None and self._worker.isRunning():
            event.ignore()
            self.status_label.setText("The current prefix operation must finish before closing this window.")
            return
        super().closeEvent(event)

    def _start_operation(self, operation: Callable[[], str]) -> None:
        if self._worker is not None:
            return
        self._set_busy(True)
        worker = _PrefixOperationWorker(operation)
        worker.succeeded.connect(self._operation_succeeded)
        worker.failed.connect(self._operation_failed)
        worker.finished.connect(self._worker_finished)
        self._worker = worker
        worker.start()

    def _operation_succeeded(self, message: str) -> None:
        self.refresh()
        QMessageBox.information(self, "Wine Prefix Manager", message)

    def _operation_failed(self, message: str) -> None:
        self.refresh()
        QMessageBox.warning(self, "Wine Prefix Manager", message[:1800])

    def _worker_finished(self) -> None:
        worker = self._worker
        self._worker = None
        if worker is not None:
            worker.deleteLater()
        self._set_busy(False)
        self.refresh()

    @staticmethod
    def _format_bytes(value: int) -> str:
        units = ("B", "KiB", "MiB", "GiB", "TiB")
        amount = float(value)
        for unit in units:
            if amount < 1024 or unit == units[-1]:
                return f"{amount:.1f} {unit}"
            amount /= 1024
        return f"{amount:.1f} TiB"

    def inspect_prefix(self) -> None:
        name = self._selected_name()
        if not name:
            QMessageBox.information(self, "Select a prefix", "Select a managed prefix first.")
            return

        def inspect_selected() -> str:
            details = self.manager.inspect(name)
            scan_note = (
                f"\nSize scan limited to {details.scanned_entries:,} entries."
                if details.scan_truncated else ""
            )
            return (
                f"Prefix: {details.name}\nArchitecture: {details.architecture}\n"
                f"State: {details.state}\nWine runtime: {details.wine_version}\n"
                f"Prefix size: {self._format_bytes(details.size_bytes)}\n"
                f"Free storage: {self._format_bytes(details.free_bytes)}"
                f"{scan_note}"
            )

        self._start_operation(inspect_selected)

    def configure_prefix(self) -> None:
        name = self._selected_name()
        if not name:
            QMessageBox.information(self, "Select a prefix", "Select a ready managed prefix first.")
            return
        try:
            self.manager.open_configuration(name)
        except PrefixManagerError as error:
            QMessageBox.warning(self, "Wine Configuration", str(error)[:1800])
            return
        self.status_label.setText(
            f"Wine configuration was started for '{name}'. Changes apply only to this prefix."
        )

    def create_prefix(self) -> None:
        name, accepted = QInputDialog.getText(
            self, "Create Wine Prefix", "Prefix name (letters, numbers, . _ -):"
        )
        if not accepted:
            return
        architecture, accepted = QInputDialog.getItem(
            self, "Prefix Architecture", "Choose the Windows environment:",
            ("win64 (recommended)", "win32"), 0, False,
        )
        if not accepted:
            return
        selected_architecture = "win32" if architecture == "win32" else "win64"
        self._start_operation(
            lambda: (
                self.manager.create(name, selected_architecture)
                and f"Wine prefix '{name}' was initialized successfully."
            )
        )

    def repair_prefix(self) -> None:
        name = self._selected_name()
        if not name:
            QMessageBox.information(self, "Select a prefix", "Select a managed prefix first.")
            return
        answer = QMessageBox.question(
            self, "Repair Wine Prefix",
            f"Repair '{name}' by stopping its Wine processes and updating Wine-managed system files? "
            "Your application data and settings will be kept. A backup is recommended for important data.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._start_operation(
            lambda: (
                self.manager.repair(name)
                and f"Wine prefix '{name}' was repaired successfully."
            )
        )

    def reset_prefix(self) -> None:
        name = self._selected_name()
        if not name:
            QMessageBox.information(self, "Select a prefix", "Select a managed prefix first.")
            return
        answer = QMessageBox.question(
            self, "Reset Wine Prefix",
            f"Reset '{name}'? This stops Wine processes using this prefix and permanently "
            "removes its Windows applications, settings, and data before recreating it.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self._start_operation(
            lambda: (
                self.manager.reset(name)
                and f"Wine prefix '{name}' was reset successfully."
            )
        )

    def remove_prefix(self) -> None:
        name = self._selected_name()
        if not name:
            QMessageBox.information(self, "Select a prefix", "Select a managed prefix first.")
            return
        answer = QMessageBox.question(
            self, "Remove Wine Prefix",
            f"Permanently remove the NexaOS-managed prefix '{name}' and all its contents? "
            "This cannot be undone.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        def remove_selected() -> str:
            self.manager.remove(name)
            return f"Wine prefix '{name}' was removed."
        self._start_operation(remove_selected)
