#!/usr/bin/env python3
"""Reviewed internal runtime adapters for Windows workloads managed by NexaCompat.

The adapters never infer compatibility. A caller must supply a Ready plan
from the NexaCompat policy client, and the selected backend must match the
adapter. Commands are passed as argv arrays; no shell is involved.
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

# Preserve desktop-session access without forwarding loader/interpreter overrides.
_SESSION_ENV_KEYS = {
    "HOME", "USER", "LOGNAME", "LANG", "PATH", "DISPLAY", "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR", "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "XDG_DATA_DIRS",
    "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY", "GDK_BACKEND", "QT_QPA_PLATFORM",
    "PULSE_SERVER", "PIPEWIRE_REMOTE", "SDL_VIDEODRIVER",
}


@dataclass(frozen=True)
class UmuWorkloadProfile:
    """Launch data from a NexaCompat workload profile, not from a shell string."""

    profile_id: str
    workload_id: str
    executable: Path
    arguments: tuple[str, ...] = ()
    store: str | None = None
    proton_path: Path | None = None


class UmuProtonAdapter:
    """Launch one profiled Windows workload through UMU's supported interface."""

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
            raise NexaCompatError("UMU is not installed. Install or repair the NexaCompat runtime components.")
        self.umu_executable = self._resolve_executable(Path(discovered))
        self._process_runner = process_runner

    @staticmethod
    def _resolve_executable(path: Path) -> Path:
        try:
            resolved = path.resolve(strict=True)
            info = resolved.stat()
        except OSError as error:
            raise NexaCompatError("The UMU launcher executable could not be resolved.") from error
        if not stat.S_ISREG(info.st_mode) or not os.access(resolved, os.X_OK):
            raise NexaCompatError("The UMU launcher is not an executable regular file.")
        return resolved

    @staticmethod
    def _resolve_windows_executable(path: Path) -> Path:
        try:
            resolved = path.resolve(strict=True)
            info = resolved.stat()
        except OSError as error:
            raise NexaCompatError("The selected game executable could not be opened.") from error
        if not stat.S_ISREG(info.st_mode) or resolved.suffix.casefold() != ".exe":
            raise NexaCompatError("A Windows workload profile must target a regular .exe file.")
        if info.st_size <= 0:
            raise NexaCompatError("The selected game executable is empty.")
        return resolved

    @staticmethod
    def _validate_profile(profile: NonSteamManagedWorkloadReference) -> None:
        if not _PROFILE_ID.fullmatch(profile.profile_id):
            raise NexaCompatError("The workload profile identifier is invalid.")
        if not _GAME_ID.fullmatch(profile.game_id):
            raise NexaCompatError("The UMU workload identifier is invalid.")
        if len(profile.arguments) > _MAX_ARGUMENTS:
            raise NexaCompatError("The workload profile contains too many launch arguments.")
        total_bytes = 0
        for argument in profile.arguments:
            if not isinstance(argument, str) or "\x00" in argument:
                raise NexaCompatError("A game launch argument is invalid.")
            total_bytes += len(argument.encode("utf-8"))
        if total_bytes > _MAX_ARGUMENT_BYTES:
            raise NexaCompatError("The workload profile launch arguments exceed the size limit.")
        if profile.store is not None and profile.store not in _ALLOWED_STORES:
            raise NexaCompatError("The workload profile specifies an unsupported store identifier.")

    def _prefix_for(self, profile_id: str) -> Path:
        prefix_root = self.home / ".local" / "share" / "nexaos" / "compat" / "prefixes"
        resolved_root = prefix_root.resolve(strict=False)
        try:
            resolved_root.relative_to(self.home)
        except ValueError as error:
            raise NexaCompatError("The NexaCompat prefix directory resolves outside the user's home.") from error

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

    def launch(self, profile: NonSteamGameProfile, plan: CompatibilityPlan):
        """Start a game only after the policy engine explicitly approved UMU."""
        self._validate_profile(profile)
        if (
            plan.status != "ready"
            or plan.launch_permitted is not True
            or plan.backend != "umu_proton"
        ):
            raise NexaCompatError("NexaCompat did not approve this game for the UMU runtime.")

        windows_executable = self._resolve_game_executable(Path(profile.executable))
        prefix = self._prefix_for(profile.profile_id)

        environment = {
            key: value
            for key, value in os.environ.items()
            if key in _SESSION_ENV_KEYS or key.startswith("LC_")
        }
        environment["HOME"] = str(self.home)
        environment["PATH"] = SYSTEM_PATH
        environment["WINEPREFIX"] = str(prefix)
        environment["GAMEID"] = profile.game_id
        if profile.store is not None:
            environment["STORE"] = profile.store

        if profile.proton_path is not None:
            try:
                proton_path = Path(profile.proton_path).resolve(strict=True)
            except OSError as error:
                raise NexaCompatError("The selected Proton runtime directory is unavailable.") from error
            if not proton_path.is_dir():
                raise NexaCompatError("The selected Proton runtime is not a directory.")
            environment["PROTONPATH"] = str(proton_path)

        command = [str(self.umu_executable), str(game_executable), *profile.arguments]
        try:
            return self._process_runner(
                command,
                cwd=str(game_executable.parent),
                env=environment,
                close_fds=True,
            )
        except OSError as error:
            raise NexaCompatError("The UMU game process could not be started.") from error


@dataclass(frozen=True)
class SteamGameProfile:
    """Steam App ID captured from the user's Steam library or a trusted profile."""

    profile_id: str
    app_id: int


class SteamProtonAdapter:
    """Ask the Steam client to launch its own installed Proton-managed title."""

    def __init__(
        self,
        *,
        xdg_open_executable: Path | str | None = None,
        process_runner: Callable = subprocess.Popen,
    ) -> None:
        discovered = xdg_open_executable or shutil.which("xdg-open", path=SYSTEM_PATH)
        if discovered is None:
            raise NexaCompatError("The desktop URL handler is unavailable; repair the NexaOS desktop integration.")
        self.xdg_open_executable = UmuProtonAdapter._resolve_executable(Path(discovered))
        self._process_runner = process_runner

    @staticmethod
    def _validate_profile(profile: SteamGameProfile) -> None:
        if not isinstance(profile.profile_id, str) or not _PROFILE_ID.fullmatch(profile.profile_id):
            raise NexaCompatError("The Steam workload profile identifier is invalid.")
        # bool is an int subclass in Python; explicitly reject it.
        if type(profile.app_id) is not int or not 1 <= profile.app_id <= 0xFFFFFFFF:
            raise NexaCompatError("The Steam App ID must be a valid nonzero 32-bit unsigned integer.")

    def launch(self, profile: SteamGameProfile, plan: CompatibilityPlan):
        """Open the canonical Steam run URI only after NexaCompat approves Proton."""
        self._validate_profile(profile)
        if (
            plan.status != "ready"
            or plan.launch_permitted is not True
            or plan.backend != "steam_proton"
        ):
            raise NexaCompatError("NexaCompat did not approve this title for Steam Proton.")

        steam_uri = f"steam://run/{profile.app_id}"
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
            raise NexaCompatError("The Steam-managed workload request could not be handed to the desktop URL handler.") from error
