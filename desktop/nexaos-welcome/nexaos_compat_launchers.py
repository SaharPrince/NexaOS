#!/usr/bin/env python3
"""Internal runtime adapters for Windows workloads managed by NexaCompat.

These adapters are implementation details, not separate user-facing launchers.
The policy engine must approve the selected backend before any process starts.
Commands are passed as argument arrays; no shell is involved.
"""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from nexaos_compat_runtime import CompatibilityPlan, NexaCompatError, SYSTEM_PATH


_PROFILE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_WORKLOAD_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ALLOWED_STORES = {
    "egs", "gog", "battlenet", "amazon", "humble", "itchio", "ubisoft",
}
_MAX_ARGUMENTS = 128
_MAX_ARGUMENT_BYTES = 16 * 1024
_WIN32_FORBIDDEN_PATH_CHARS = frozenset('<>:"|?*\\')
_WIN32_RESERVED_PATH_NAMES = {
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CONERR$",
}

# Preserve desktop-session access without forwarding loader/interpreter overrides.
_SESSION_ENV_KEYS = {
    "HOME", "USER", "LOGNAME", "LANG", "PATH", "DISPLAY", "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR", "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "XDG_DATA_DIRS",
    "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY", "GDK_BACKEND", "QT_QPA_PLATFORM",
    "PULSE_SERVER", "PIPEWIRE_REMOTE", "SDL_VIDEODRIVER",
}


@dataclass(frozen=True)
class UmuWorkloadProfile:
    """Internal launch metadata for one Windows executable handled by UMU."""

    profile_id: str
    workload_id: str
    executable: Path
    arguments: tuple[str, ...] = ()
    store_id: str | None = None
    proton_path: Path | None = None


class UmuProtonAdapter:
    """Run a Windows executable through UMU's supported runtime interface."""

    def __init__(
        self,
        *,
        home: Path | str | None = None,
        umu_executable: Path | str | None = None,
        process_runner: Callable = subprocess.Popen,
    ) -> None:
        self.home = Path(home if home is not None else Path.home()).resolve(strict=True)
        if not self.home.is_dir():
            raise NexaCompatError("The NexaCompat home directory is not a directory.")
        discovered = umu_executable or shutil.which("umu-run", path=SYSTEM_PATH)
        if discovered is None:
            raise NexaCompatError(
                "UMU is not installed. Repair the NexaCompat runtime components."
            )
        self.umu_executable = self._resolve_executable(Path(discovered))
        self._process_runner = process_runner

    @staticmethod
    def _resolve_executable(path: Path) -> Path:
        try:
            resolved = path.resolve(strict=True)
            info = resolved.stat()
        except OSError as error:
            raise NexaCompatError("The runtime executable could not be resolved.") from error
        if not stat.S_ISREG(info.st_mode) or not os.access(resolved, os.X_OK):
            raise NexaCompatError("The runtime entry point is not an executable regular file.")
        return resolved

    @staticmethod
    def _resolve_windows_executable(path: Path) -> Path:
        try:
            resolved = path.resolve(strict=True)
            info = resolved.stat()
        except OSError as error:
            raise NexaCompatError("The selected Windows executable could not be opened.") from error
        if not stat.S_ISREG(info.st_mode) or resolved.suffix.casefold() != ".exe":
            raise NexaCompatError("A Windows workload profile must target a regular .exe file.")
        if info.st_size <= 0:
            raise NexaCompatError("The selected Windows executable is empty.")
        return resolved

    @staticmethod
    def _umu_windows_path(path: Path) -> str:
        """Map a host executable through Wine's default Z: drive.

        Proton's Unix-path mode starts the target through umu.exe. That shim can
        deadlock while waiting for input-idle on headless workloads, even after
        the child has completed. Passing the equivalent Z: path selects
        Proton's direct Wine launch path instead.
        """
        if not path.is_absolute():
            raise NexaCompatError("The selected Windows executable path is not absolute.")

        for component in path.parts[1:]:
            if (
                any(
                    ord(character) < 32 or character in _WIN32_FORBIDDEN_PATH_CHARS
                    for character in component
                )
                or component.endswith((" ", "."))
            ):
                raise NexaCompatError(
                    "The selected executable path contains a component that Windows cannot address."
                )
            device_name = component.split(".", 1)[0].upper()
            if (
                device_name in _WIN32_RESERVED_PATH_NAMES
                or re.fullmatch(r"(?:COM|LPT)[1-9]", device_name)
            ):
                raise NexaCompatError(
                    "The selected executable path contains a reserved Windows device name."
                )

        return "Z:" + path.as_posix().replace("/", "\\")

    @staticmethod
    def _validate_profile(profile: UmuWorkloadProfile) -> None:
        if not isinstance(profile.profile_id, str) or not _PROFILE_ID.fullmatch(profile.profile_id):
            raise NexaCompatError("The workload profile identifier is invalid.")
        if not isinstance(profile.workload_id, str) or not _WORKLOAD_ID.fullmatch(profile.workload_id):
            raise NexaCompatError("The UMU workload identifier is invalid.")
        if len(profile.arguments) > _MAX_ARGUMENTS:
            raise NexaCompatError("The workload profile contains too many launch arguments.")
        total_bytes = 0
        for argument in profile.arguments:
            if not isinstance(argument, str) or "\x00" in argument:
                raise NexaCompatError("A Windows workload launch argument is invalid.")
            total_bytes += len(argument.encode("utf-8"))
        if total_bytes > _MAX_ARGUMENT_BYTES:
            raise NexaCompatError("The workload profile launch arguments exceed the size limit.")
        if profile.store_id is not None and profile.store_id not in _ALLOWED_STORES:
            raise NexaCompatError("The workload profile specifies an unsupported store identifier.")

    def _prefix_for(self, profile_id: str) -> Path:
        prefix_root = self.home / ".local" / "share" / "nexaos" / "compat" / "prefixes"
        resolved_root = prefix_root.resolve(strict=False)
        try:
            resolved_root.relative_to(self.home)
        except ValueError as error:
            raise NexaCompatError(
                "The NexaCompat prefix directory resolves outside the user's home."
            ) from error

        try:
            resolved_root.mkdir(mode=0o700, parents=True, exist_ok=True)
            root_info = resolved_root.stat()
            if not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != os.getuid():
                raise NexaCompatError("The NexaCompat prefix directory has an unexpected owner or type.")
            if root_info.st_mode & 0o077:
                raise NexaCompatError("The NexaCompat prefix directory is writable by other users.")

            prefix = resolved_root / profile_id
            try:
                prefix_info = prefix.lstat()
            except FileNotFoundError:
                prefix.mkdir(mode=0o700)
                prefix_info = prefix.lstat()
            if stat.S_ISLNK(prefix_info.st_mode) or not stat.S_ISDIR(prefix_info.st_mode):
                raise NexaCompatError("The workload prefix is not a private directory.")
            if prefix_info.st_uid != os.getuid() or prefix_info.st_mode & 0o077:
                raise NexaCompatError("The workload prefix has unsafe ownership or permissions.")
            return prefix.resolve(strict=True)
        except NexaCompatError:
            raise
        except OSError as error:
            raise NexaCompatError("The NexaCompat workload prefix could not be prepared.") from error

    def launch(self, profile: UmuWorkloadProfile, plan: CompatibilityPlan):
        """Start a Windows workload only after NexaCompat approves the UMU backend."""
        self._validate_profile(profile)
        if (
            plan.status != "ready"
            or plan.launch_permitted is not True
            or plan.backend != "umu_proton"
        ):
            raise NexaCompatError(
                "NexaCompat did not approve this Windows workload for the UMU runtime."
            )

        executable = self._resolve_windows_executable(Path(profile.executable))
        executable_argument = self._umu_windows_path(executable)
        prefix = self._prefix_for(profile.profile_id)

        environment = {
            key: value
            for key, value in os.environ.items()
            if key in _SESSION_ENV_KEYS or key.startswith("LC_")
        }
        environment["HOME"] = str(self.home)
        environment["PATH"] = SYSTEM_PATH
        environment["WINEPREFIX"] = str(prefix)
        # UMU preserves this host path for Proton game-drive setup while the
        # executable argument selects Proton's direct Z: drive launch path.
        environment["STEAM_COMPAT_INSTALL_PATH"] = str(executable.parent)
        # GAMEID is UMU's upstream environment variable. NexaCompat supplies an
        # internal workload identifier; users never configure it themselves.
        environment["GAMEID"] = profile.workload_id
        if profile.store_id is not None:
            environment["STORE"] = profile.store_id

        if profile.proton_path is not None:
            try:
                proton_path = Path(profile.proton_path).resolve(strict=True)
            except OSError as error:
                raise NexaCompatError("The selected Proton runtime directory is unavailable.") from error
            if not proton_path.is_dir():
                raise NexaCompatError("The selected Proton runtime is not a directory.")
            environment["PROTONPATH"] = str(proton_path)

        command = [str(self.umu_executable), executable_argument, *profile.arguments]
        try:
            return self._process_runner(
                command,
                cwd=str(executable.parent),
                env=environment,
                close_fds=True,
            )
        except OSError as error:
            raise NexaCompatError("The UMU Windows workload could not be started.") from error


@dataclass(frozen=True)
class SteamManagedWorkloadReference:
    """Internal Steam App ID handoff for a workload owned by Steam."""

    profile_id: str
    app_id: int


class SteamProtonAdapter:
    """Delegate Steam-owned workload startup to the official Steam client."""

    def __init__(
        self,
        *,
        xdg_open_executable: Path | str | None = None,
        process_runner: Callable = subprocess.Popen,
    ) -> None:
        discovered = xdg_open_executable or shutil.which("xdg-open", path=SYSTEM_PATH)
        if discovered is None:
            raise NexaCompatError(
                "The desktop URL handler is unavailable; repair the NexaOS desktop integration."
            )
        self.xdg_open_executable = UmuProtonAdapter._resolve_executable(Path(discovered))
        self._process_runner = process_runner

    @staticmethod
    def _validate_reference(reference: SteamManagedWorkloadReference) -> None:
        if not isinstance(reference.profile_id, str) or not _PROFILE_ID.fullmatch(reference.profile_id):
            raise NexaCompatError("The Steam workload profile identifier is invalid.")
        # bool is an int subclass; explicitly reject it.
        if type(reference.app_id) is not int or not 1 <= reference.app_id <= 0xFFFFFFFF:
            raise NexaCompatError("The Steam App ID must be a valid nonzero 32-bit unsigned integer.")

    def launch(self, reference: SteamManagedWorkloadReference, plan: CompatibilityPlan):
        """Hand off to Steam only after NexaCompat approves the Steam backend."""
        self._validate_reference(reference)
        if (
            plan.status != "ready"
            or plan.launch_permitted is not True
            or plan.backend != "steam_proton"
        ):
            raise NexaCompatError(
                "NexaCompat did not approve this Windows workload for Steam Proton."
            )

        steam_uri = f"steam://run/{reference.app_id}"
        environment = {
            key: value
            for key, value in os.environ.items()
            if key in _SESSION_ENV_KEYS or key.startswith("LC_")
        }
        environment["PATH"] = SYSTEM_PATH
        try:
            return self._process_runner(
                [str(self.xdg_open_executable), steam_uri],
                env=environment,
                close_fds=True,
            )
        except OSError as error:
            raise NexaCompatError(
                "The Steam-managed workload request could not be handed to the desktop URL handler."
            ) from error
