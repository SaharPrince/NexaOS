#!/usr/bin/env python3
"""Register and launch Windows desktop applications through the system Wine runtime.

The compatibility path is upstream Wine; this module provides NexaOS desktop
registration, per-prefix selection, and direct process hand-off. A Wine prefix
is a configuration boundary, not a security sandbox.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from PyQt6.QtCore import QThread, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QDialog,
    QFileDialog,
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

from nexaos_prefix_manager import (
    WinePrefix,
    WinePrefixDialog,
    WinePrefixManager,
    PrefixManagerError,
)
from nexaos_compat_runtime import (
    LoadedWindowsRuntimeProfile,
    NexaCompatClient,
    NexaCompatError,
    load_windows_runtime_profile,
)
from nexaos_compat_launchers import wine_z_path_for_host_executable
from nexaos_app_inspector import NexaAppInspector, PeInspectionError
from nexaos_runtime_manager import NexaRuntimeManager, RuntimeProvisionError
from nexaos_known_app_profiles import (
    KNOWN_APPLICATION_PROFILES,
    lookup_known_app_profile,
)
from nexaos_umu_database import (
    SUPPORTED_UMU_STORES,
    UmuGameDatabaseClient,
    UmuGameDatabaseError,
    UmuGameEntry,
    validate_umu_game_profile,
    validate_umu_game_selection,
)

_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,63}\Z")
_PREFIX_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,47}\Z")
_ID_RE = re.compile(r"[0-9a-f]{32}\Z")
_APP_EXTENSIONS = {".exe", ".com"}
_INSTALLER_EXTENSIONS = {".exe", ".msi"}
_MAX_REGISTRY_BYTES = 256 * 1024
_SYSTEM_PATH = "/usr/bin:/usr/games:/bin"

ANTI_CHEAT_PROFILE_LABELS = {
    "unknown": "Unknown — require verification",
    "not_required": "Desktop application — no anti-cheat",
    "user_mode_linux_module_enabled": "Publisher-enabled legacy EAC/BattlEye (trusted title metadata only)",
    "publisher_enablement_required": "Publisher Linux/Proton enablement required — blocked",
    "easy_anti_cheat_linux_v2": "Easy Anti-Cheat Linux v2 — vendor host checks required",
    "kernel_mode_driver_required": "Windows kernel anti-cheat — unsupported",
}
ANTI_CHEAT_PROFILE_VALUES = tuple(
    key for key in ANTI_CHEAT_PROFILE_LABELS
    if key != "user_mode_linux_module_enabled"
)
_PERSISTED_ANTI_CHEAT_PROFILE_VALUES = frozenset(ANTI_CHEAT_PROFILE_LABELS)

# Fixed, reviewed Winetricks verbs for the native runtime import families
# recognized by nexaos_app_inspector. No profile or executable can supply
# a verb, URL, package name, or shell fragment. The resolver proposes these
# only for exact missing imports in the chosen Wine prefix; user consent and
# the installed verb-catalogue check remain mandatory.
NATIVE_RUNTIME_WINETRICKS_VERBS = {
    "gdi_plus": "gdiplus",
    "msxml3": "msxml3",
    "msxml4": "msxml4",
    "msxml6": "msxml6",
    "xml_lite": "xmllite",
    "rich_edit_20": "riched20",
    "rich_edit_41": "msftedit",
    "line_services": "msls31",
    "visual_basic_6": "vb6run",
    "vc_redist_6": "vcrun6sp6",
    "vc_redist_2003": "vcrun2003",
    "vc_redist_2005": "vcrun2005",
    "vc_redist_2008": "vcrun2008",
    "vc_redist_2010": "vcrun2010",
    "vc_redist_2012": "vcrun2012",
    "vc_redist_2013": "vcrun2013",
    "vc_redist_v14": "vcrun2022",
}

# Legacy DirectX helper components are mapped only when an exact imported DLL
# is missing from the app directory and architecture-correct prefix path.
DIRECTX_RUNTIME_WINETRICKS_VERBS = {
    "directx_d3dx9": "d3dx9",
    "directx_d3dx10": "d3dx10_43",
    "directx_d3dx11": "d3dx11_43",
    "directx_d3dcompiler_42": "d3dcompiler_42",
    "directx_d3dcompiler_43": "d3dcompiler_43",
    "directx_d3dcompiler_46": "d3dcompiler_46",
    "directx_d3dcompiler_47": "d3dcompiler_47",
    "directx_dinput8": "dinput8",
    "directx_xinput": "xinput",
    "directx_xaudio29": "xaudio29",
}

# Exact runtime verbs present in the upstream Winetricks catalogue. We choose
# only by a parsed, bounded runtime profile; unknown versions are never guessed.
LEGACY_DOTNET_FRAMEWORK_VERBS = {
    "2.0": "dotnet35",
    "3.0": "dotnet35",
    "3.5": "dotnet35",
    "4.0": "dotnet48",
    "4.5": "dotnet48",
    "4.5.1": "dotnet48",
    "4.5.2": "dotnet48",
    "4.6": "dotnet48",
    "4.6.1": "dotnet48",
    "4.6.2": "dotnet48",
    "4.7": "dotnet48",
    "4.7.1": "dotnet48",
    "4.7.2": "dotnet48",
    "4.8": "dotnet48",
}
MODERN_DOTNET_WINETRICKS_VERBS = {
    # Legacy .NET Core trains need minor-version matching: the verbs install 2.1 and 3.1.
    ("Microsoft.NETCore.App", "2.1"): "dotnetcore2",
    ("Microsoft.NETCore.App", "3.1"): "dotnetcore3",
    # Current and recent .NET runtime major versions with upstream Winetricks verbs.
    ("Microsoft.NETCore.App", "6"): "dotnet6",
    ("Microsoft.NETCore.App", "7"): "dotnet7",
    ("Microsoft.NETCore.App", "8"): "dotnet8",
    ("Microsoft.NETCore.App", "9"): "dotnet9",
    ("Microsoft.NETCore.App", "10"): "dotnet10",
    ("Microsoft.WindowsDesktop.App", "3.1"): "dotnetcoredesktop3",
    ("Microsoft.WindowsDesktop.App", "6"): "dotnetdesktop6",
    ("Microsoft.WindowsDesktop.App", "7"): "dotnetdesktop7",
    ("Microsoft.WindowsDesktop.App", "8"): "dotnetdesktop8",
    ("Microsoft.WindowsDesktop.App", "9"): "dotnetdesktop9",
    ("Microsoft.WindowsDesktop.App", "10"): "dotnetdesktop10",
}


class WindowsAppError(RuntimeError):
    """A user-displayable Windows application manager error."""


@dataclass(frozen=True)
class WindowsApp:
    app_id: str
    name: str
    executable: str
    prefix_name: str
    architecture: str
    created_at: str
    anti_cheat: str = "unknown"
    umu_game_id: str | None = None
    umu_store: str | None = None
    umu_codename: str | None = None
    umu_database_revision: str | None = None


class WindowsAppRegistry:
    """Store shortcuts for applications in user-owned NexaOS Wine prefixes."""

    def __init__(self, root: Path | None = None) -> None:
        default_root = (
            Path.home().resolve()
            / ".local" / "share" / "nexaos" / "windows-apps"
        )
        self.root = Path(root) if root is not None else default_root
        self.database_name = "applications.json"

    @staticmethod
    def validate_name(name: str) -> str:
        if not isinstance(name, str):
            raise WindowsAppError("The application name must be text.")
        normalized = name.strip()
        if not _NAME_RE.fullmatch(normalized) or not any(c.isalnum() for c in normalized):
            raise WindowsAppError(
                "Use a name between 1 and 64 characters. Avoid control characters."
            )
        return normalized

    @staticmethod
    def validate_prefix_name(name: str) -> str:
        if not isinstance(name, str) or not _PREFIX_RE.fullmatch(name):
            raise WindowsAppError("The selected Wine prefix name is invalid.")
        return name

    @staticmethod
    def _verify_owned_directory(path: Path) -> None:
        try:
            info = path.lstat()
        except OSError as error:
            raise WindowsAppError(f"Could not access the Windows application registry: {error}") from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise WindowsAppError("The Windows application registry path is not a real directory.")
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise WindowsAppError("The Windows application registry directory must be owned by you and private.")

    def _ensure_root(self) -> Path:
        try:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as error:
            raise WindowsAppError(f"Could not create the Windows application registry: {error}") from error
        self._verify_owned_directory(self.root)
        return self.root

    @staticmethod
    def _record_to_app(record: object) -> WindowsApp:
        if not isinstance(record, dict):
            raise WindowsAppError("The Windows application registry contains an invalid record.")
        app_id = record.get("app_id")
        name = record.get("name")
        executable = record.get("executable")
        prefix_name = record.get("prefix_name")
        architecture = record.get("architecture")
        created_at = record.get("created_at")
        anti_cheat = record.get("anti_cheat", "unknown")
        if anti_cheat not in _PERSISTED_ANTI_CHEAT_PROFILE_VALUES:
            raise WindowsAppError("The Windows application registry contains an invalid anti-cheat profile.")
        try:
            umu_profile = validate_umu_game_profile(
                record.get("umu_game_id"),
                record.get("umu_store"),
                record.get("umu_codename"),
                record.get("umu_database_revision"),
            )
        except ValueError as error:
            raise WindowsAppError(
                "The Windows application registry contains an invalid UMU game profile."
            ) from error
        if not isinstance(app_id, str) or not _ID_RE.fullmatch(app_id):
            raise WindowsAppError("The Windows application registry contains an invalid application ID.")
        name = WindowsAppRegistry.validate_name(name)
        if not isinstance(executable, str) or not Path(executable).is_absolute():
            raise WindowsAppError("The Windows application registry contains an invalid executable path.")
        path = Path(executable)
        if path.suffix.lower() not in _APP_EXTENSIONS:
            raise WindowsAppError("The Windows application registry contains an unsupported file type.")
        prefix_name = WindowsAppRegistry.validate_prefix_name(prefix_name)
        if architecture not in ("win32", "win64"):
            raise WindowsAppError("The Windows application registry contains an invalid architecture.")
        if not isinstance(created_at, str) or not created_at or len(created_at) > 64:
            raise WindowsAppError("The Windows application registry contains an invalid timestamp.")
        return WindowsApp(
            app_id, name, executable, prefix_name, architecture, created_at,
            anti_cheat, *umu_profile,
        )

    def list_applications(self) -> tuple[WindowsApp, ...]:
        if not self.root.exists():
            return ()
        self._verify_owned_directory(self.root)
        database = self.root / self.database_name
        try:
            fd = os.open(
                database,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            )
        except FileNotFoundError:
            return ()
        except OSError as error:
            raise WindowsAppError(f"Could not read the Windows application registry: {error}") from error
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
                or info.st_size > _MAX_REGISTRY_BYTES
            ):
                raise WindowsAppError("The Windows application registry file has unsafe type, ownership, permissions, or size.")
            chunks: list[bytes] = []
            remaining = _MAX_REGISTRY_BYTES + 1
            while remaining:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        if len(raw) > _MAX_REGISTRY_BYTES:
            raise WindowsAppError("The Windows application registry is too large to read safely.")
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise WindowsAppError("The Windows application registry is not valid JSON.") from error
        if not isinstance(decoded, list) or len(decoded) > 1000:
            raise WindowsAppError("The Windows application registry has an invalid top-level structure.")
        applications = tuple(self._record_to_app(item) for item in decoded)
        ids = [app.app_id for app in applications]
        if len(ids) != len(set(ids)):
            raise WindowsAppError("The Windows application registry contains duplicate application IDs.")
        return tuple(sorted(applications, key=lambda app: (app.name.casefold(), app.app_id)))

    def _write_applications(self, applications: tuple[WindowsApp, ...]) -> None:
        root = self._ensure_root()
        database = root / self.database_name
        encoded = json.dumps(
            [app.__dict__ for app in applications],
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        if len(encoded) > _MAX_REGISTRY_BYTES:
            raise WindowsAppError("The Windows application list is full; remove unused shortcuts first.")
        temporary_name = f".applications.{uuid.uuid4().hex}.tmp"
        directory_fd = os.open(
            root,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            flags = (
                os.O_WRONLY | os.O_CREAT | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            )
            file_fd = os.open(temporary_name, flags, 0o600, dir_fd=directory_fd)
            try:
                view = memoryview(encoded)
                while view:
                    written = os.write(file_fd, view)
                    if written <= 0:
                        raise OSError("short write while updating application registry")
                    view = view[written:]
                os.fsync(file_fd)
            finally:
                os.close(file_fd)
            os.replace(
                temporary_name,
                self.database_name,
                src_dir_fd=directory_fd,
                dst_dir_fd=directory_fd,
            )
            os.fsync(directory_fd)
        except OSError as error:
            raise WindowsAppError(f"Could not save the Windows application list: {error}") from error
        finally:
            try:
                os.unlink(temporary_name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            os.close(directory_fd)

    def add_application(
        self,
        name: str,
        executable: Path | str,
        prefix_name: str,
        architecture: str,
        anti_cheat: str = "unknown",
        umu_game_id: str | None = None,
        umu_store: str | None = None,
        umu_codename: str | None = None,
        umu_database_revision: str | None = None,
    ) -> WindowsApp:
        normalized_name = self.validate_name(name)
        if anti_cheat == "user_mode_linux_module_enabled":
            raise WindowsAppError(
                "Publisher Linux anti-cheat enablement can only come from a trusted, "
                "version-scoped NexaOS title profile."
            )
        if anti_cheat not in ANTI_CHEAT_PROFILE_VALUES:
            raise WindowsAppError("Choose a recognized anti-cheat compatibility profile.")
        try:
            umu_profile = validate_umu_game_profile(
                umu_game_id, umu_store, umu_codename, umu_database_revision
            )
        except ValueError as error:
            raise WindowsAppError("Choose a complete, verified UMU game profile.") from error
        normalized_prefix = self.validate_prefix_name(prefix_name)
        if architecture not in ("win32", "win64"):
            raise WindowsAppError("Choose a 32-bit or 64-bit Wine prefix.")
        selected = Path(executable).expanduser()
        if not selected.is_absolute():
            raise WindowsAppError("Choose an application using an absolute file path.")
        try:
            info = selected.lstat()
        except OSError as error:
            raise WindowsAppError(f"The selected Windows application is unavailable: {error}") from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
            raise WindowsAppError("Choose a non-empty regular Windows application file, not a symbolic link.")
        resolved = selected.resolve(strict=True)
        if resolved.suffix.lower() not in _APP_EXTENSIONS:
            raise WindowsAppError("Choose a Windows .exe or .com application.")
        applications = self.list_applications()
        for app in applications:
            if app.executable == str(resolved) and app.prefix_name == normalized_prefix:
                raise WindowsAppError("That application is already registered for this Wine prefix.")
        app = WindowsApp(
            app_id=uuid.uuid4().hex,
            name=normalized_name,
            executable=str(resolved),
            prefix_name=normalized_prefix,
            architecture=architecture,
            created_at=datetime.now(timezone.utc).isoformat(),
            anti_cheat=anti_cheat,
            umu_game_id=umu_profile[0],
            umu_store=umu_profile[1],
            umu_codename=umu_profile[2],
            umu_database_revision=umu_profile[3],
        )
        self._write_applications((*applications, app))
        return app

    def update_anti_cheat_profile(self, app_id: str, anti_cheat: str) -> WindowsApp:
        if anti_cheat == "user_mode_linux_module_enabled":
            raise WindowsAppError(
                "Publisher Linux anti-cheat enablement can only come from a trusted, "
                "version-scoped NexaOS title profile."
            )
        if anti_cheat not in ANTI_CHEAT_PROFILE_VALUES:
            raise WindowsAppError("Choose a recognized anti-cheat compatibility profile.")
        selected = self.get_application(app_id)
        updated = WindowsApp(
            app_id=selected.app_id,
            name=selected.name,
            executable=selected.executable,
            prefix_name=selected.prefix_name,
            architecture=selected.architecture,
            created_at=selected.created_at,
            anti_cheat=anti_cheat,
            umu_game_id=selected.umu_game_id,
            umu_store=selected.umu_store,
            umu_codename=selected.umu_codename,
            umu_database_revision=selected.umu_database_revision,
        )
        applications = self.list_applications()
        self._write_applications(tuple(
            updated if app.app_id == selected.app_id else app
            for app in applications
        ))
        return updated

    def update_umu_game_profile(
        self,
        app_id: str,
        game_id: str | None,
        store: str | None,
        codename: str | None,
        database_revision: str | None,
    ) -> WindowsApp:
        """Set or clear a profile selected from the pinned UMU metadata snapshot."""
        try:
            profile = validate_umu_game_profile(
                game_id, store, codename, database_revision
            )
        except ValueError as error:
            raise WindowsAppError("Choose a complete UMU game profile from the database.") from error
        selected = self.get_application(app_id)
        updated = WindowsApp(
            app_id=selected.app_id,
            name=selected.name,
            executable=selected.executable,
            prefix_name=selected.prefix_name,
            architecture=selected.architecture,
            created_at=selected.created_at,
            anti_cheat=selected.anti_cheat,
            umu_game_id=profile[0],
            umu_store=profile[1],
            umu_codename=profile[2],
            umu_database_revision=profile[3],
        )
        applications = self.list_applications()
        self._write_applications(tuple(
            updated if app.app_id == selected.app_id else app
            for app in applications
        ))
        return updated

    def get_application(self, app_id: str) -> WindowsApp:
        if not isinstance(app_id, str) or not _ID_RE.fullmatch(app_id):
            raise WindowsAppError("Select a valid registered Windows application.")
        selected = next((app for app in self.list_applications() if app.app_id == app_id), None)
        if selected is None:
            raise WindowsAppError("That Windows application shortcut no longer exists.")
        return selected

    def remove_application(self, app_id: str) -> None:
        selected = self.get_application(app_id)
        applications = self.list_applications()
        self._write_applications(tuple(app for app in applications if app.app_id != selected.app_id))


class WindowsAppRunner:
    """Start registered programs with Wine in a selected NexaOS-managed prefix."""

    SESSION_ENVIRONMENT = (
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_SESSION_TYPE",
        "XDG_CURRENT_DESKTOP",
        "DESKTOP_SESSION",
        "PULSE_SERVER",
        "PIPEWIRE_REMOTE",
        "LANG",
        "LC_ALL",
        "LC_MESSAGES",
    )

    def __init__(
        self,
        wine_path: Path | None = None,
        winetricks_path: Path | None = None,
        launcher: Callable | None = None,
        compatibility_client: NexaCompatClient | None = None,
        runtime_manager: NexaRuntimeManager | None = None,
        app_inspector: NexaAppInspector | None = None,
        runtime_initializer: Callable | None = None,
        runtime_profile_root: Path | None = None,
    ) -> None:
        self.wine_path = Path(wine_path) if wine_path is not None else Path("/usr/bin/wine")
        self.winetricks_path = (
            Path(winetricks_path) if winetricks_path is not None
            else Path("/usr/bin/winetricks")
        )
        self._launcher = launcher or subprocess.Popen
        self.compatibility_client = compatibility_client or NexaCompatClient()
        self.runtime_manager = runtime_manager or NexaRuntimeManager()
        self.app_inspector = app_inspector or NexaAppInspector()
        self.runtime_profile_root = (
            Path(runtime_profile_root)
            if runtime_profile_root is not None
            else Path.home() / ".config" / "nexaos" / "compatibility" / "profiles"
        )
        self.last_runtime_assessment = None
        self.last_native_runtime_assessment = None
        self.last_api_family_requirements = ()
        self.last_dynamic_import_hints = None
        self._runtime_initializer = runtime_initializer or subprocess.run

    def ensure_runtime_ready(self) -> None:
        """Repair the fixed system runtime before a prefix or app is launched."""
        try:
            self.runtime_manager.ensure_all_components_ready()
        except RuntimeProvisionError as error:
            raise WindowsAppError(f"NexaOS could not prepare the Windows runtime: {error}") from error

    def native_runtime_repair_verbs(
        self, executable: Path | str, prefix: WinePrefix
    ) -> tuple[str, ...]:
        """Return reviewed verbs for missing GDI+, MSXML, VC++, and DirectX imports.

        This is a read-only preflight. It never trusts executable metadata to
        provide commands, and it offers repair only for the Wine adapter;
        UMU/Proton prefixes remain managed by UMU.
        """
        prefix_path = self._validate_prefix(prefix)
        selected = Path(executable)
        assessor = getattr(self.app_inspector, "assess_native_runtime_requirements", None)
        if not callable(assessor):
            return ()
        try:
            hints = self.app_inspector.inspect(selected)
        except PeInspectionError as error:
            raise WindowsAppError(
                f"NexaOS could not safely inspect this Windows executable: {error}"
            ) from error
        assessment = assessor(
            selected,
            prefix_path,
            hints,
            prefix.architecture,
        )
        self.last_native_runtime_assessment = assessment
        if getattr(assessment, "status", None) != "missing_imports":
            return ()

        plan = self._ensure_compatibility_plan(hints.graphics_requirement)
        if plan.backend != "wine":
            return ()

        verbs: list[str] = []
        for requirement in getattr(assessment, "runtimes", ()):
            if not getattr(requirement, "missing_libraries", ()):
                continue
            runtime_id = getattr(requirement, "runtime_id", None)
            if runtime_id == "directx_xact":
                verb = "xact_x64" if hints.architecture == "x64" else "xact"
            else:
                verb = (
                    NATIVE_RUNTIME_WINETRICKS_VERBS.get(runtime_id)
                    or DIRECTX_RUNTIME_WINETRICKS_VERBS.get(runtime_id)
                )
            if verb is None:
                raise WindowsAppError(
                    "A missing native prerequisite has no reviewed automatic repair mapping. "
                    "The application was not modified."
                )
            if verb not in verbs:
                verbs.append(verb)
        return tuple(verbs)

    def start_native_runtime_repair(
        self, executable: Path | str, prefix: WinePrefix
    ):
        """Start an explicitly approved, fixed-verb Winetricks repair.

        Winetricks is not run in quiet mode: publisher license and setup
        prompts remain visible. The process is started without a shell and
        uses only the selected private prefix and a bounded desktop environment.
        """
        verbs = self.native_runtime_repair_verbs(executable, prefix)
        return self._start_winetricks_verbs(verbs, prefix)

    def managed_runtime_repair_verbs(
        self, executable: Path | str, prefix: WinePrefix
    ) -> tuple[str, ...]:
        """Map missing, declared .NET prerequisites to fixed upstream verbs.

        Exact-version or unsupported requirements are deliberately left
        unresolved rather than silently selecting a different runtime. The
        selected backend must be Wine; Proton prefixes are managed by UMU.
        """
        prefix_path = self._validate_prefix(prefix)
        selected = Path(executable)
        try:
            hints = self.app_inspector.inspect(selected)
        except PeInspectionError as error:
            raise WindowsAppError(
                f"NexaOS could not safely inspect this Windows executable: {error}"
            ) from error

        assessor = getattr(self.app_inspector, "assess_runtime_requirements", None)
        if not callable(assessor):
            return ()
        assessment = assessor(
            selected, prefix_path, hints, prefix.architecture
        )
        self.last_runtime_assessment = assessment
        runtime_family = getattr(assessment, "runtime_family", None)
        status = getattr(assessment, "status", None)
        if status == "wine_mono_prefix_runtime_missing" and runtime_family == "dotnet_framework":
            target = getattr(assessment, "target_framework", None) or ""
            match = re.fullmatch(
                r"\.NETFramework,Version=v(?P<version>\d+\.\d+(?:\.\d+){0,2})"
                r"(?:,Profile=[A-Za-z][A-Za-z0-9._-]{0,31})?",
                target,
                re.IGNORECASE,
            )
            if match is None:
                return ()
            verb = LEGACY_DOTNET_FRAMEWORK_VERBS.get(match.group("version"))
            if verb is None:
                return ()
        elif runtime_family == "dotnet" and status in {
            "frameworks_not_found", "frameworks_partially_present"
        }:
            profile = getattr(hints, "runtime_requirements", None)
            # Winetricks installs the current patch for a major runtime. It
            # cannot satisfy an application that explicitly disables roll-forward.
            if getattr(profile, "roll_forward", None) == "Disable":
                return ()
            missing = [
                item for item in getattr(assessment, "frameworks", ())
                if not getattr(item, "available_versions", ())
            ]
            if not missing:
                return ()
            selected_verbs: list[str] = []
            for framework in missing:
                version = getattr(framework, "required_version", "")
                version_match = re.match(
                    r"^(?P<major>\d+)(?:\.(?P<minor>\d+))?(?:\.|$)",
                    version,
                )
                if version_match is None:
                    return ()
                major = version_match.group("major")
                minor = version_match.group("minor")
                # .NET Core 2.1/3.1 are distinct runtime trains; do not treat
                # 2.0/3.0 as equivalent simply because the major number matches.
                runtime_train = (
                    f"{major}.{minor}"
                    if major in {"2", "3"} and minor is not None
                    else major
                )
                key = (getattr(framework, "name", ""), runtime_train)
                verb = MODERN_DOTNET_WINETRICKS_VERBS.get(key)
                # A partially recognized framework set must not be installed
                # incompletely; return no automatic action unless all are mapped.
                if verb is None:
                    return ()
                if verb not in selected_verbs:
                    selected_verbs.append(verb)
            verb = tuple(selected_verbs)
        else:
            return ()

        plan = self._ensure_compatibility_plan(hints.graphics_requirement)
        if plan.backend != "wine":
            return ()
        return verb if isinstance(verb, tuple) else (verb,)

    def compatibility_runtime_repair_verbs(
        self, executable: Path | str, prefix: WinePrefix
    ) -> tuple[str, ...]:
        """Combine reviewed native and managed runtime repair actions."""
        native = self.native_runtime_repair_verbs(executable, prefix)
        managed = self.managed_runtime_repair_verbs(executable, prefix)
        return tuple(dict.fromkeys((*native, *managed)))

    def _start_winetricks_verbs(self, verbs: tuple[str, ...], prefix: WinePrefix):
        allowed_verbs = (
            set(NATIVE_RUNTIME_WINETRICKS_VERBS.values())
            | set(DIRECTX_RUNTIME_WINETRICKS_VERBS.values())
            | {"xact", "xact_x64"}
            | set(LEGACY_DOTNET_FRAMEWORK_VERBS.values())
            | set(MODERN_DOTNET_WINETRICKS_VERBS.values())
        )
        if not verbs or len(set(verbs)) != len(verbs) or any(
            not isinstance(verb, str) or verb not in allowed_verbs for verb in verbs
        ):
            raise WindowsAppError("The requested Windows runtime repair is not in the reviewed allowlist.")
        self.ensure_runtime_ready()
        try:
            candidate = self.winetricks_path.resolve(strict=True)
            info = candidate.lstat()
        except OSError as error:
            raise WindowsAppError(f"Winetricks is unavailable: {error}") from error
        if (
            not candidate.is_absolute()
            or not stat.S_ISREG(info.st_mode)
            or info.st_uid not in {0, os.getuid()}
            or info.st_mode & 0o022
            or not os.access(candidate, os.X_OK)
        ):
            raise WindowsAppError(
                "The installed Winetricks executable is missing or has unsafe permissions."
            )

        try:
            catalogue = self._runtime_initializer(
                [str(candidate), "list-all"],
                cwd=str(Path.home()),
                env=self.build_environment(prefix),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=20.0,
                close_fds=True,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise WindowsAppError(
                "The installed Winetricks verb catalogue could not be verified; "
                "no runtime changes were made."
            ) from error
        catalogue_output = getattr(catalogue, "stdout", None)
        if (
            getattr(catalogue, "returncode", 1) != 0
            or not isinstance(catalogue_output, str)
            or not catalogue_output.strip()
            or len(catalogue_output) > 1_048_576
        ):
            raise WindowsAppError(
                "The installed Winetricks verb catalogue is unavailable or invalid; "
                "no runtime changes were made."
            )
        available_verbs = {
            fields[0].casefold()
            for line in catalogue_output.splitlines()
            if (fields := line.strip().split())
            and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_=-]*", fields[0])
        }
        unavailable = tuple(verb for verb in verbs if verb.casefold() not in available_verbs)
        if unavailable:
            raise WindowsAppError(
                "This installed Winetricks version does not provide the required verb(s): "
                f"{', '.join(unavailable)}. Update the verified compatibility runtime "
                "before repairing; no runtime changes were made."
            )

        try:
            return self._launcher(
                [str(candidate), *verbs],
                cwd=str(Path.home()),
                env=self.build_environment(prefix),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as error:
            raise WindowsAppError(
                f"Could not start the approved Windows runtime repair: {error}"
            ) from error

    def start_compatibility_runtime_repair(
        self, executable: Path | str, prefix: WinePrefix
    ):
        """Run the combined, explicitly approved Windows prerequisite repair."""
        verbs = self.compatibility_runtime_repair_verbs(executable, prefix)
        return self._start_winetricks_verbs(verbs, prefix)

    def _resolve_wine(self) -> Path:
        candidate = self.wine_path
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as error:
            raise WindowsAppError(f"Wine is not installed: {error}") from error
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise WindowsAppError("The system Wine runtime is missing or not executable.")
        return resolved

    def _load_runtime_profile(
        self,
        app: WindowsApp,
        executable_architecture: str,
    ) -> LoadedWindowsRuntimeProfile | None:
        """Load only the private profile bound to this registered app and PE architecture."""
        root = self.runtime_profile_root
        try:
            root_info = root.lstat()
        except FileNotFoundError:
            return None
        except OSError as error:
            raise WindowsAppError(f"Could not inspect the Windows runtime profile directory: {error}") from error
        if (
            stat.S_ISLNK(root_info.st_mode)
            or not stat.S_ISDIR(root_info.st_mode)
            or root_info.st_uid != os.getuid()
            or root_info.st_mode & 0o077
        ):
            raise WindowsAppError("The Windows runtime profile directory must be a private user-owned directory with mode 0700.")
        profile_path = root / f"{app.app_id}.toml"
        try:
            profile_path.lstat()
        except FileNotFoundError:
            return None
        except OSError as error:
            raise WindowsAppError(f"Could not inspect the registered app runtime profile: {error}") from error
        try:
            return load_windows_runtime_profile(
                profile_path,
                expected_app_id=app.app_id,
                expected_architecture=executable_architecture,
            )
        except NexaCompatError as error:
            raise WindowsAppError(f"The registered app runtime profile was rejected: {error}") from error

    @staticmethod
    def _default_umu_game_profile(
        app: WindowsApp,
        executable_architecture: str,
    ) -> LoadedWindowsRuntimeProfile:
        """Create the canonical pinned Proton profile for game workloads."""
        return LoadedWindowsRuntimeProfile(
            app_id=app.app_id,
            architecture=executable_architecture,
            category="game",
            anti_cheat="not_required",
            executable=app.executable,
            core_policy={
                "schema_version": 1,
                "category": "game",
                "preferred": "proton_umu",
                "wine_version": "11.0",
                "proton_version": "11.0-3",
                "wow64": True,
                "dxvk_version": "3.2.1",
                "vkd3d_proton_version": "3.2",
                "prefer_vulkan_1_3": True,
                "low_igpu_fallback": "disabled",
                "software_fallback": "wine_d3d",
                "ntsync_preferred": True,
            },
            dependencies={"wine_mono": False, "vc_redist": [], "fonts": []},
            use_bubblewrap=True,
            strict_sha256=True,
        )

    @staticmethod
    def _most_restrictive_anti_cheat(*requirements: str) -> str:
        """A user profile may tighten, never weaken, an anti-cheat gate."""
        rank = {
            "not_required": 0,
            "unknown": 1,
            "publisher_enablement_required": 2,
            "user_mode_linux_module_enabled": 2,
            "easy_anti_cheat_linux_v2": 3,
            "kernel_mode_driver_required": 4,
        }
        valid = [value for value in requirements if value in rank]
        return max(valid, key=lambda value: rank[value]) if valid else "unknown"
    def _ensure_compatibility_plan(
        self,
        graphics: str = "none",
        anti_cheat: str = "not_required",
        runtime_profile: LoadedWindowsRuntimeProfile | None = None,
    ):
        """Require one canonical workload plan for graphics and anti-cheat requirements."""
        try:
            options = {"anti_cheat": anti_cheat, "graphics": graphics}
            if runtime_profile is not None:
                options["runtime_profile"] = runtime_profile
            options["runtime_manager"] = self.runtime_manager
            plan = self.compatibility_client.plan_windows_workload(**options)
        except NexaCompatError as error:
            raise WindowsAppError(f"NexaCompat could not verify the runtime: {error}") from error
        if (
            plan.status != "ready"
            or plan.backend not in {"wine", "umu_proton"}
            or not plan.launch_permitted
        ):
            reason = {
                "runtime_unavailable": "The signed title profile requires a runtime bundle that is not installed or verified.",
                "runtime_integrity_failure": "The selected Windows runtime failed SHA-256 verification.",
                "graphics_unavailable": "The selected title requires a graphics runtime or GPU capability that is unavailable.",
                "needs_publisher_enablement": "The publisher has not enabled the required compatibility support.",
                "needs_anti_cheat_verification": "The application's anti-cheat requirements have not been verified.",
                "needs_eac_linux_v2_host_readiness": "This device does not yet meet the verified host-security requirements for EAC Linux v2.",
                "needs_eac_linux_v2_verification": "EAC Linux v2 still needs verified host-security evidence and publisher approval for this exact game build.",
                "needs_eac_linux_v2_service_setup": "The official EAC Linux v2 vendor service must be installed through the supported game setup.",
                "blocked_eac_linux_v2_host": "This device does not meet one or more EAC Linux v2 host security requirements.",
                "blocked_kernel_mode_driver": "Unsupported on Linux: requires Windows kernel anti-cheat and publisher enablement.",
                "unsupported_windows_kernel_driver": "Unsupported on Linux: this application requires a Windows kernel-mode .sys driver. NexaCompat never loads Windows kernel drivers.",
                "sandbox_unavailable": "The required Linux application sandbox is not available or could not be verified.",
                "invalid_execution_profile": "The signed NexaCompat execution profile is invalid or requests an unsupported runtime.",
                "invalid_workload": "The selected Windows application profile is invalid.",
            }.get(plan.status, "NexaCompat did not approve this application runtime plan.")
            raise WindowsAppError(reason)
        if (
            hasattr(plan, "sha256_verified")
            and (
                not plan.sha256_verified
                or not getattr(plan, "isolation_required", False)
                or not getattr(plan, "shared_read_only_runtime_bundle", False)
                or not getattr(plan, "prefix_directory", None)
            )
        ):
            raise WindowsAppError(
                "NexaCompat did not provide a fully verified, isolated, version-scoped runtime plan."
            )
        return plan

    def _resolve_umu(self) -> Path:
        """Resolve only the runtime-manager-verified UMU executable."""
        resolver = getattr(self.runtime_manager, "verified_umu_executable", None)
        candidate = resolver() if callable(resolver) else None
        if candidate is None:
            raise WindowsAppError("The verified UMU/Proton runtime is unavailable.")
        try:
            resolved = Path(candidate).resolve(strict=True)
        except OSError as error:
            raise WindowsAppError(
                f"The verified UMU runtime could not be resolved: {error}"
            ) from error
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise WindowsAppError("The verified UMU runtime is missing or not executable.")
        return resolved

    @staticmethod
    def _validate_prefix(prefix: WinePrefix) -> Path:
        if prefix.state != "ready" or prefix.architecture not in ("win32", "win64"):
            raise WindowsAppError("Select a ready 32-bit or 64-bit NexaOS Wine prefix.")
        path = Path(prefix.path)
        try:
            info = path.lstat()
        except OSError as error:
            raise WindowsAppError(f"The selected Wine prefix is unavailable: {error}") from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise WindowsAppError("The selected Wine prefix is not a real directory.")
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise WindowsAppError("The selected Wine prefix is not a private directory owned by this user.")
        return path

    @classmethod
    def build_environment(cls, prefix: WinePrefix) -> dict[str, str]:
        prefix_path = cls._validate_prefix(prefix)
        environment = {
            "HOME": str(Path.home()),
            "PATH": _SYSTEM_PATH,
            "WINEPREFIX": str(prefix_path),
            "WINEARCH": prefix.architecture,
            "WINEDEBUG": "-all",
        }
        for key in cls.SESSION_ENVIRONMENT:
            value = os.environ.get(key)
            if value:
                environment[key] = value
        return environment

    @classmethod
    def build_umu_environment(
        cls,
        prefix: WinePrefix,
        *,
        install_directory: Path | str | None = None,
        game_id: str | None = None,
        store: str | None = None,
    ) -> dict[str, str]:
        """Build a narrow UMU environment with optional database-backed game metadata."""
        prefix_path = cls._validate_prefix(prefix)
        try:
            selected_game_id, selected_store = validate_umu_game_selection(game_id, store)
        except ValueError as error:
            raise WindowsAppError("The registered UMU game profile is invalid.") from error
        environment = {
            "HOME": str(Path.home()),
            "PATH": _SYSTEM_PATH,
            "WINEPREFIX": str(prefix_path),
            # Unmapped workloads retain neutral GAMEID=0 and no STORE override.
            "GAMEID": selected_game_id or "0",
            # Direct launches avoid waiting for an unrelated wineserver session.
            "PROTON_VERB": "run",
        }
        if selected_store is not None:
            environment["STORE"] = selected_store
        if install_directory is not None:
            environment["STEAM_COMPAT_INSTALL_PATH"] = str(Path(install_directory))
        for key in cls.SESSION_ENVIRONMENT:
            value = os.environ.get(key)
            if value:
                environment[key] = value
        return environment

    @staticmethod
    def build_application_command(wine: Path, app: WindowsApp) -> list[str]:
        return [str(wine), app.executable]

    @staticmethod
    def build_installer_command(wine: Path, installer: Path) -> list[str]:
        extension = installer.suffix.lower()
        if extension == ".msi":
            return [str(wine), "msiexec", "/i", str(installer)]
        if extension == ".exe":
            return [str(wine), str(installer)]
        raise WindowsAppError("Choose a Windows .exe or .msi installer.")

    @staticmethod
    def _umu_executable_argument(path: Path) -> str:
        try:
            return wine_z_path_for_host_executable(path)
        except NexaCompatError as error:
            raise WindowsAppError(
                "The selected Windows file path cannot be represented safely through Wine's Z: drive."
            ) from error

    @classmethod
    def build_umu_application_command(cls, umu: Path, app: WindowsApp) -> list[str]:
        windows_path = cls._umu_executable_argument(Path(app.executable))
        return [str(umu), windows_path]

    @classmethod
    def build_umu_installer_command(cls, umu: Path, installer: Path) -> list[str]:
        extension = installer.suffix.lower()
        if extension == ".msi":
            windows_path = cls._umu_executable_argument(installer)
            return [str(umu), "msiexec", "/i", windows_path]
        if extension == ".exe":
            windows_path = cls._umu_executable_argument(installer)
            return [str(umu), windows_path]
        raise WindowsAppError("Choose a Windows .exe or .msi installer.")

    def _prepare_umu_prefix(
        self,
        umu: Path,
        prefix: WinePrefix,
        *,
        proton_path: Path | None = None,
    ) -> None:
        """Initialize this prefix using the same pinned Proton build as launch."""
        prefix_path = self._validate_prefix(prefix)
        environment = self.build_umu_environment(
            prefix,
            install_directory=prefix_path / "drive_c",
        )
        if proton_path is not None:
            try:
                environment["PROTONPATH"] = str(proton_path.resolve(strict=True))
            except OSError as error:
                raise WindowsAppError(
                    "The pinned Proton runtime could not be resolved before prefix initialization."
                ) from error
        # Initialize Proton through a real Windows command inside the prefix.
        # UMU's empty-executable mode reports ShellExecuteEx failure even though
        # it has already created some prefix files, so it is not a valid
        # success condition for NexaCompat runtime preparation.
        command = [
            str(umu),
            r"C:\windows\system32\cmd.exe",
            "/c",
            "exit",
            "0",
        ]
        try:
            result = self._runtime_initializer(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                close_fds=True,
                env=environment,
                timeout=600,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise WindowsAppError(
                "UMU/Proton runtime preparation timed out. The Windows program was not launched."
            ) from error
        except OSError as error:
            raise WindowsAppError(
                f"Could not initialize the selected prefix through UMU/Proton: {error}"
            ) from error
        if result.returncode != 0:
            detail = (
                (result.stderr or "").strip()[-800:]
                if isinstance(result.stderr, str)
                else ""
            )
            suffix = f" Details: {detail}" if detail else ""
            raise WindowsAppError(
                "UMU/Proton could not prepare its compatibility runtime. "
                f"The Windows program was not launched.{suffix}"
            )

    def _bubblewrap_command(
        self,
        command: list[str],
        prefix_path: Path,
        working_directory: Path,
        environment: dict[str, str],
    ) -> tuple[list[str], dict[str, str]]:
        resolver = getattr(self.runtime_manager, "verified_bubblewrap_executable", None)
        executable = resolver() if callable(resolver) else None
        if executable is None:
            raise WindowsAppError("This runtime profile requires a trusted bubblewrap executable, which is unavailable.")
        try:
            bubblewrap = Path(executable).resolve(strict=True)
        except OSError as error:
            raise WindowsAppError("The verified bubblewrap executable could not be resolved.") from error
        if not bubblewrap.is_file() or not os.access(bubblewrap, os.X_OK):
            raise WindowsAppError("The verified bubblewrap executable is missing or not executable.")

        private_home = prefix_path / ".nexa-home"
        private_tmp = prefix_path / ".nexa-tmp"
        private_cache = private_home / ".cache"
        private_config = private_home / ".config"
        private_data = private_home / ".local" / "share"
        for directory in (private_home, private_tmp, private_cache, private_config, private_data):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = directory.lstat()
            if (
                stat.S_ISLNK(info.st_mode)
                or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
            ):
                raise WindowsAppError("The per-app sandbox home/cache directory has unsafe ownership or permissions.")

        child_environment = dict(environment)
        child_environment.update({
            "HOME": str(private_home),
            "XDG_CACHE_HOME": str(private_cache),
            "XDG_CONFIG_HOME": str(private_config),
            "XDG_DATA_HOME": str(private_data),
            "TMPDIR": str(private_tmp),
            "TMP": str(private_tmp),
            "TEMP": str(private_tmp),
        })
        args = [
            str(bubblewrap),
            "--die-with-parent",
            "--new-session",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--ro-bind", "/", "/",
            "--dev", "/dev",
            "--proc", "/proc",
            "--bind", str(prefix_path), str(prefix_path),
            "--tmpfs", "/tmp",
            "--dir", "/tmp/.X11-unix",
        ]
        # Preserve the X11 socket across the private temporary-filesystem mount.
        # The alias is placed inside this app's writable prefix and is read-only.
        host_x11 = Path("/tmp/.X11-unix")
        if host_x11.is_dir() and not host_x11.is_symlink():
            x11_alias = prefix_path / ".nexa-host-x11"
            x11_alias.mkdir(mode=0o700, exist_ok=True)
            args.extend([
                "--ro-bind-try", str(host_x11), str(x11_alias),
                "--ro-bind-try", str(x11_alias), "/tmp/.X11-unix",
            ])
        # Expose only hardware device nodes needed by a Windows workload.
        for device in ("/dev/dri", "/dev/snd", "/dev/input"):
            selected = Path(device)
            if selected.is_dir() and not selected.is_symlink():
                args.extend(["--dev-bind-try", device, device])
        ntsync = Path("/dev/ntsync")
        if ntsync.exists() and not ntsync.is_symlink():
            args.extend(["--dev-bind-try", str(ntsync), str(ntsync)])
        args.extend(["--chdir", str(working_directory), "--", *command])
        return args, child_environment
    def _start(
        self,
        command: list[str],
        prefix: WinePrefix,
        *,
        working_directory: Path,
        environment: dict[str, str] | None = None,
        sandbox: bool = False,
    ):
        prefix_path = self._validate_prefix(prefix)
        if not os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY"):
            raise WindowsAppError("No graphical desktop session is available to display the Windows application.")
        child_environment = environment if environment is not None else self.build_environment(prefix)
        if sandbox:
            command, child_environment = self._bubblewrap_command(
                command,
                prefix_path,
                working_directory,
                child_environment,
            )
        try:
            return self._launcher(
                command,
                cwd=str(working_directory),
                env=child_environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as error:
            raise WindowsAppError(f"Could not start the Windows application: {error}") from error

    def launch_application(self, app: WindowsApp, prefix: WinePrefix):
        known_profile = lookup_known_app_profile(app.name)
        if known_profile is not None and not known_profile.compatibility_path_allowed:
            raise WindowsAppError(known_profile.policy_message)
        if app.prefix_name != prefix.name or app.architecture != prefix.architecture:
            raise WindowsAppError("This application shortcut belongs to a different Wine prefix.")
        executable = Path(app.executable)
        try:
            info = executable.lstat()
        except OSError as error:
            raise WindowsAppError(f"The registered application is unavailable: {error}") from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or executable.suffix.lower() not in _APP_EXTENSIONS:
            raise WindowsAppError("The registered application is no longer a regular Windows executable.")
        self.ensure_runtime_ready()
        try:
            hints = self.app_inspector.inspect(executable)
        except PeInspectionError as error:
            raise WindowsAppError(
                f"NexaOS could not safely inspect this Windows executable: {error}"
            ) from error
        self.last_api_family_requirements = getattr(
            hints, "api_family_requirements", ()
        )
        self.last_dynamic_import_hints = getattr(
            hints, "dynamic_import_hints", None
        )
        runtime_assessor = getattr(
            self.app_inspector, "assess_runtime_requirements", None
        )
        self.last_runtime_assessment = (
            runtime_assessor(
                executable,
                prefix.path,
                hints,
                prefix.architecture,
            )
            if callable(runtime_assessor)
            else None
        )
        native_runtime_assessor = getattr(
            self.app_inspector, "assess_native_runtime_requirements", None
        )
        self.last_native_runtime_assessment = (
            native_runtime_assessor(
                executable,
                prefix.path,
                hints,
                prefix.architecture,
            )
            if callable(native_runtime_assessor)
            else None
        )
        if hints.architecture == "x64" and prefix.architecture != "win64":
            raise WindowsAppError(
                "This 64-bit Windows executable requires a 64-bit NexaOS prefix."
            )

        runtime_profile = self._load_runtime_profile(app, hints.architecture)
        known_anti_cheat = (
            known_profile.anti_cheat_profile
            if known_profile is not None and known_profile.anti_cheat_profile is not None
            else app.anti_cheat
        )
        if (
            runtime_profile is None
            and (
                app.umu_game_id is not None
                or known_profile is not None
                and known_profile.runtime_target in {
                    "windows_game",
                    "umu_proton_eac_linux_v2",
                }
            )
        ):
            runtime_profile = self._default_umu_game_profile(
                app, hints.architecture
            )
        is_game_workload = bool(
            app.umu_game_id is not None
            or runtime_profile is not None and runtime_profile.category == "game"
        )
        trusted_game_profile = bool(
            known_profile is not None
            and known_profile.runtime_target in {
                "windows_game",
                "umu_proton_eac_linux_v2",
            }
            and known_profile.anti_cheat_profile is not None
        )
        if is_game_workload and not trusted_game_profile:
            known_anti_cheat = self._most_restrictive_anti_cheat(
                known_anti_cheat, "unknown"
            )
        trusted_publisher_profile = bool(
            known_profile is not None
            and known_profile.anti_cheat_profile == "user_mode_linux_module_enabled"
        )
        if (
            known_anti_cheat == "user_mode_linux_module_enabled"
            and not trusted_publisher_profile
        ):
            known_anti_cheat = "publisher_enablement_required"
        if runtime_profile is not None:
            profile_anti_cheat = runtime_profile.anti_cheat
            if (
                profile_anti_cheat == "publisher_enablement_required"
                and known_anti_cheat == "user_mode_linux_module_enabled"
            ):
                # Only the trusted built-in title profile can supply publisher
                # opt-in evidence; the user TOML profile cannot assert it.
                anti_cheat_requirement = known_anti_cheat
            else:
                anti_cheat_requirement = self._most_restrictive_anti_cheat(
                    known_anti_cheat,
                    profile_anti_cheat,
                )
        else:
            anti_cheat_requirement = known_anti_cheat
        plan = self._ensure_compatibility_plan(
            hints.graphics_requirement,
            anti_cheat=anti_cheat_requirement,
            runtime_profile=runtime_profile,
        )
        if runtime_profile is not None:
            dependencies = runtime_profile.dependencies
            if dependencies["vc_redist"] or dependencies["fonts"]:
                raise WindowsAppError(
                    "This profile requests VC++ or font dependencies, but no verified per-artifact SHA-256 catalogue is staged. No installer was downloaded or launched."
                )
            if dependencies["wine_mono"] and plan.backend == "wine":
                mono_resolver = getattr(self.runtime_manager, "verified_wine_mono_payload", None)
                if not callable(mono_resolver) or mono_resolver() is None:
                    raise WindowsAppError(
                        "The profile requires Wine Mono, but its pinned SHA-256-verified MSI is unavailable."
                    )
        if getattr(plan, "prefix_directory", None) is not None and plan.prefix_directory != prefix.name:
            raise WindowsAppError(
                "NexaCompat selected a dedicated version-scoped prefix "
                f"({plan.prefix_directory}), but this shortcut still uses "
                f"({prefix.name}). Reassign the shortcut to the NexaCompat-managed prefix before launching."
            )

        if plan.backend == "wine":
            wine = self._resolve_wine()
            try:
                prefix_manager = WinePrefixManager(
                    root=prefix.path.parent,
                    runtime_manager=self.runtime_manager,
                )
                prefix_manager.verify_graphics_runtime(
                    prefix.name, hints.graphics_requirement
                )
            except (PrefixManagerError, OSError) as error:
                raise WindowsAppError(
                    f"NexaCompat could not verify this prefix's graphics runtime: {error}"
                ) from error
            command = self.build_application_command(wine, app)
            environment = self.build_environment(prefix)
        elif plan.backend == "umu_proton":
            umu = self._resolve_umu()
            proton_root = None
            if runtime_profile is not None:
                proton_resolver = getattr(self.runtime_manager, "verified_proton_runtime", None)
                candidate = proton_resolver() if callable(proton_resolver) else None
                if candidate is None:
                    raise WindowsAppError(
                        "The profile selected Proton, but the complete SHA-256-verified Proton 11.0-3 bundle is unavailable."
                    )
                try:
                    proton_root = Path(candidate).resolve(strict=True)
                except OSError as error:
                    raise WindowsAppError(
                        "The verified Proton 11.0-3 bundle could not be resolved."
                    ) from error
            self._prepare_umu_prefix(umu, prefix, proton_path=proton_root)
            command = self.build_umu_application_command(umu, app)
            environment = self.build_umu_environment(
                prefix,
                install_directory=executable.parent,
                game_id=app.umu_game_id,
                store=app.umu_store,
            )
            if proton_root is not None:
                environment["PROTONPATH"] = str(proton_root)
                if getattr(plan, "wow64", False):
                    environment["PROTON_USE_WOW64"] = "1"
        else:
            raise WindowsAppError(
                "NexaCompat selected an execution backend that has no desktop adapter."
            )

        if getattr(plan, "vkd3d_no_descriptor_heap", False):
            environment["VKD3D_CONFIG"] = "no_descriptor_heap"
        if getattr(plan, "software_fallback_llvmpipe", False):
            environment["LIBGL_ALWAYS_SOFTWARE"] = "1"

        return self._start(
            command,
            prefix,
            working_directory=executable.parent,
            environment=environment,
            sandbox=runtime_profile is not None and runtime_profile.use_bubblewrap,
        )

    def install_program(self, installer: Path | str, prefix: WinePrefix):
        selected = Path(installer).expanduser()
        try:
            info = selected.lstat()
        except OSError as error:
            raise WindowsAppError(f"The selected installer is unavailable: {error}") from error
        if not selected.is_absolute() or stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
            raise WindowsAppError("Choose a non-empty installer file using an absolute path.")
        selected = selected.resolve(strict=True)
        known_profile = lookup_known_app_profile(selected.stem)
        if known_profile is not None and not known_profile.compatibility_path_allowed:
            raise WindowsAppError(known_profile.policy_message)
        self.ensure_runtime_ready()
        graphics = "none"
        self.last_api_family_requirements = ()
        self.last_dynamic_import_hints = None
        if selected.suffix.lower() == ".exe":
            try:
                hints = self.app_inspector.inspect(selected)
            except PeInspectionError as error:
                raise WindowsAppError(
                    f"NexaOS could not safely inspect this installer: {error}"
                ) from error
            self.last_api_family_requirements = getattr(
                hints, "api_family_requirements", ()
            )
            self.last_dynamic_import_hints = getattr(
                hints, "dynamic_import_hints", None
            )
            if hints.architecture == "x64" and prefix.architecture != "win64":
                raise WindowsAppError(
                    "This 64-bit Windows installer requires a 64-bit NexaOS prefix."
                )
            graphics = hints.graphics_requirement

        plan = self._ensure_compatibility_plan(graphics)
        if plan.backend == "wine":
            wine = self._resolve_wine()
            command = self.build_installer_command(wine, selected)
            environment = self.build_environment(prefix)
        elif plan.backend == "umu_proton":
            umu = self._resolve_umu()
            self._prepare_umu_prefix(umu, prefix)
            command = self.build_umu_installer_command(umu, selected)
            environment = self.build_umu_environment(
                prefix,
                install_directory=selected.parent,
            )
        else:
            raise WindowsAppError(
                "NexaCompat selected an execution backend that has no installer adapter."
            )
        return self._start(
            command,
            prefix,
            working_directory=selected.parent,
            environment=environment,
        )

    def open_wine_tool(self, tool: str, prefix: WinePrefix):
        if tool not in ("uninstaller", "winecfg"):
            raise WindowsAppError("That Wine maintenance tool is not supported.")
        wine = self._resolve_wine()
        command = [str(wine), tool]
        return self._start(command, prefix, working_directory=Path.home())

    def open_winetricks(self, prefix: WinePrefix):
        """Open the system Winetricks GUI for the selected Wine prefix."""
        try:
            executable = self.winetricks_path.resolve(strict=True)
        except OSError as error:
            raise WindowsAppError(f"Winetricks is not installed: {error}") from error
        if not executable.is_file() or not os.access(executable, os.X_OK):
            raise WindowsAppError("The system Winetricks command is missing or not executable.")
        return self._start([str(executable)], prefix, working_directory=Path.home())



@dataclass(frozen=True)
class WindowsAppCandidate:
    """A likely main application executable found after an installation."""
    name: str
    executable: Path
    score: int


@dataclass(frozen=True)
class AutomaticInstallResult:
    """Result of provisioning a dedicated prefix and running one installer."""
    app_name: str
    prefix: WinePrefix
    installer_returncode: int
    candidates: tuple[WindowsAppCandidate, ...]


class WindowsAppAutoSetup:
    """Automatically create a prefix, run an installer, and discover launch targets."""

    MAX_SCAN_ENTRIES = 30_000
    MAX_SCAN_DEPTH = 14
    MAX_CANDIDATES = 50
    SKIPPED_EXECUTABLE_NAMES = {
        "uninstall.exe", "uninstaller.exe", "setup.exe", "update.exe",
        "updater.exe", "crashpad_handler.exe", "maintenancetool.exe",
        "msiexec.exe", "wineboot.exe", "winecfg.exe", "explorer.exe",
        "regedit.exe", "notepad.exe", "cmd.exe", "rundll32.exe",
        "dxsetup.exe", "vcredist.exe", "vc_redist.x64.exe", "vc_redist.x86.exe",
    }

    def __init__(
        self,
        prefix_manager: WinePrefixManager | None = None,
        runner: WindowsAppRunner | None = None,
    ) -> None:
        self.prefix_manager = prefix_manager or WinePrefixManager()
        self.runner = runner or WindowsAppRunner()

    @staticmethod
    def validate_installer(installer: Path | str) -> Path:
        selected = Path(installer).expanduser()
        if not selected.is_absolute():
            raise WindowsAppError("Choose an installer using an absolute file path.")
        try:
            info = selected.lstat()
        except OSError as error:
            raise WindowsAppError(f"The selected installer is unavailable: {error}") from error
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or info.st_size <= 0
        ):
            raise WindowsAppError("The installer must be a non-empty regular file, not a symbolic link.")
        if selected.suffix.lower() not in _INSTALLER_EXTENSIONS:
            raise WindowsAppError("Choose a Windows .exe or .msi installer.")
        return selected.resolve(strict=True)

    def allocate_prefix_name(self, app_name: str) -> str:
        normalized = WindowsAppRegistry.validate_name(app_name)
        slug = re.sub(r"[^A-Za-z0-9._-]+", "-", normalized.strip()).strip(".-_").lower()
        slug = (slug or "windows-app")[:38]
        existing = {item.name.casefold() for item in self.prefix_manager.list_prefixes()}
        candidate = slug
        suffix = 2
        while candidate.casefold() in existing:
            tail = f"-{suffix}"
            candidate = f"{slug[:48 - len(tail)]}{tail}"
            suffix += 1
        return candidate

    @classmethod
    def discover_installed_executables(
        cls,
        prefix: WinePrefix,
        app_name: str = "",
    ) -> tuple[WindowsAppCandidate, ...]:
        """Scan common app install folders without following links or unbounded traversal."""
        root = Path(prefix.path) / "drive_c"
        try:
            root_info = root.lstat()
        except OSError:
            return ()
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            return ()

        scan_roots: list[tuple[Path, int]] = [
            (root / "Program Files", 100),
            (root / "Program Files (x86)", 100),
            (root / "Games", 90),
            (root / "ProgramData", 45),
        ]
        users = root / "users"
        try:
            user_entries = list(os.scandir(users))
        except OSError:
            user_entries = []
        for entry in user_entries[:100]:
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
                user_root = Path(entry.path)
                scan_roots.append((user_root / "AppData" / "Local" / "Programs", 85))
                scan_roots.append((user_root / "AppData" / "Local", 65))
                scan_roots.append((user_root / "AppData" / "Roaming", 55))

        pending = [
            (directory, 0, score)
            for directory, score in scan_roots
            if directory.is_dir() and not directory.is_symlink()
        ]
        candidates: dict[str, WindowsAppCandidate] = {}
        scanned = 0
        preferred = re.sub(r"[^a-z0-9]+", "", app_name.casefold())

        while pending and scanned < cls.MAX_SCAN_ENTRIES:
            directory, depth, base_score = pending.pop()
            try:
                with os.scandir(directory) as entries:
                    for entry in entries:
                        scanned += 1
                        if scanned > cls.MAX_SCAN_ENTRIES:
                            break
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            if (
                                depth < cls.MAX_SCAN_DEPTH
                                and entry.name.casefold() not in {
                                    "windows", "temp", "tmp", "cache", "caches",
                                    "crashdumps", "internet explorer",
                                }
                            ):
                                pending.append((Path(entry.path), depth + 1, base_score))
                            continue
                        if not stat.S_ISREG(info.st_mode):
                            continue
                        if Path(entry.name).suffix.casefold() != ".exe" or info.st_size <= 0:
                            continue
                        lowered = entry.name.casefold()
                        if lowered in cls.SKIPPED_EXECUTABLE_NAMES:
                            continue
                        if lowered.startswith(("unins", "uninstall", "setup-", "update-", "vc_redist")):
                            continue
                        normalized = re.sub(r"[^a-z0-9]+", "", Path(entry.name).stem.casefold())
                        score = base_score + min(depth, 8)
                        if info.st_size >= 128 * 1024:
                            score += 10
                        if preferred and preferred in normalized:
                            score += 35
                        elif preferred and normalized and normalized in preferred:
                            score += 20
                        candidate_path = Path(entry.path)
                        candidates[str(candidate_path)] = WindowsAppCandidate(
                            name=candidate_path.stem[:64],
                            executable=candidate_path,
                            score=score,
                        )
            except OSError:
                continue

        ordered = sorted(
            candidates.values(),
            key=lambda item: (-item.score, item.name.casefold(), str(item.executable).casefold()),
        )
        return tuple(ordered[:cls.MAX_CANDIDATES])

    def install(
        self,
        installer: Path | str,
        app_name: str,
        architecture: str = "win64",
    ) -> AutomaticInstallResult:
        """Provision a fresh prefix and complete installer/discovery automatically.

        Publisher license, account, and other installer consent prompts remain
        interactive. Prefix creation, environment selection, and app discovery
        are handled by NexaOS.
        """
        selected = self.validate_installer(installer)
        normalized_name = WindowsAppRegistry.validate_name(app_name)
        if architecture not in ("win32", "win64"):
            raise WindowsAppError("Choose a supported 32-bit or 64-bit application architecture.")

        # Runtime repair must happen before WinePrefixManager invokes wineboot.
        ensure_runtime = getattr(self.runner, "ensure_runtime_ready", None)
        if ensure_runtime is not None:
            ensure_runtime()
        prefix_name = self.allocate_prefix_name(normalized_name)
        self.prefix_manager.create(prefix_name, architecture)
        prefix = next(
            (item for item in self.prefix_manager.list_prefixes()
             if item.name == prefix_name and item.state == "ready"),
            None,
        )
        if prefix is None:
            raise WindowsAppError(f"NexaOS created '{prefix_name}', but Wine did not produce a ready prefix.")

        try:
            process = self.runner.install_program(selected, prefix)
        except Exception as error:
            raise WindowsAppError(
                f"The dedicated Wine prefix '{prefix_name}' was created, but its installer could not start: {error}"
            ) from error
        try:
            returncode = process.wait()
        except OSError as error:
            raise WindowsAppError(
                f"The installer was started in '{prefix_name}', but its exit status could not be collected: {error}"
            ) from error

        refreshed = next(
            (item for item in self.prefix_manager.list_prefixes()
             if item.name == prefix_name and item.state == "ready"),
            None,
        )
        if refreshed is None:
            raise WindowsAppError(
                f"The installer finished, but the dedicated Wine prefix '{prefix_name}' is no longer ready."
            )
        candidates = self.discover_installed_executables(refreshed, normalized_name)
        return AutomaticInstallResult(
            app_name=normalized_name,
            prefix=refreshed,
            installer_returncode=int(returncode),
            candidates=candidates,
        )


class _AutomaticInstallWorker(QThread):
    completed = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(
        self,
        coordinator: WindowsAppAutoSetup,
        installer: Path,
        app_name: str,
    ) -> None:
        super().__init__()
        self.coordinator = coordinator
        self.installer = installer
        self.app_name = app_name

    def run(self) -> None:
        try:
            result = self.coordinator.install(self.installer, self.app_name, architecture="win64")
        except Exception as error:
            self.failed.emit(str(error))
        else:
            self.completed.emit(result)


class WindowsAppManagerDialog(QDialog):
    """Register and launch Windows apps through Wine in managed prefixes."""

    def __init__(
        self,
        parent=None,
        registry: WindowsAppRegistry | None = None,
        prefix_manager: WinePrefixManager | None = None,
        runner: WindowsAppRunner | None = None,
    ) -> None:
        super().__init__(parent)
        self.registry = registry or WindowsAppRegistry()
        self.prefix_manager = prefix_manager or WinePrefixManager()
        self.runner = runner or WindowsAppRunner()
        self.auto_setup = WindowsAppAutoSetup(self.prefix_manager, self.runner)
        self.umu_database_client = UmuGameDatabaseClient()
        self._automatic_install_worker: _AutomaticInstallWorker | None = None
        self._active_processes: list[subprocess.Popen] = []
        self.setWindowTitle("Windows Applications")
        self.setMinimumSize(820, 500)
        self.resize(980, 620)

        layout = QVBoxLayout(self)
        heading = QLabel("Windows Applications")
        heading.setStyleSheet("font-size: 22px; font-weight: 700;")
        layout.addWidget(heading)

        warning = QLabel(
            "Windows programs use the integrated Wine/Proton runtime. For legacy EAC/BattlEye, "
            "select the Proton profile only when the publisher has enabled Linux/Proton support; "
            "the game's own anti-cheat still makes the final decision. EAC Linux v2 requires "
            "separate host-security and vendor checks. Unsupported Windows kernel anti-cheat "
            "drivers are blocked. Profiles never bypass anti-cheat checks. Wine prefixes are "
            "not security sandboxes; only install software from sources you trust."
        )
        warning.setWordWrap(True)
        layout.addWidget(warning)

        prefix_row = QHBoxLayout()
        prefix_row.addWidget(QLabel("Wine prefix:"))
        self.prefix_combo = QComboBox()
        self.prefix_combo.currentIndexChanged.connect(self._selection_changed)
        prefix_row.addWidget(self.prefix_combo, 1)
        self.manage_prefixes_button = QPushButton("Manage prefixes…")
        self.manage_prefixes_button.clicked.connect(self.manage_prefixes)
        prefix_row.addWidget(self.manage_prefixes_button)
        layout.addLayout(prefix_row)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ("Application", "Prefix", "Architecture", "Anti-cheat profile", "Executable")
        )
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSortingEnabled(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.itemSelectionChanged.connect(self._selection_changed)
        layout.addWidget(self.table, 1)

        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label)

        actions = QHBoxLayout()
        tools = QHBoxLayout()
        self.auto_install_button = QPushButton("Install & set up automatically…")
        self.add_button = QPushButton("Add installed app…")
        self.install_button = QPushButton("Install into selected prefix…")
        self.run_button = QPushButton("Launch")
        self.anticheat_button = QPushButton("Set anti-cheat profile…")
        self.game_fixes_button = QPushButton("Game-specific Proton fixes…")
        self.uninstall_button = QPushButton("Wine uninstaller…")
        self.configure_button = QPushButton("Wine configuration…")
        self.winetricks_button = QPushButton("Windows components (Winetricks)…")
        self.remove_button = QPushButton("Remove shortcut")
        self.refresh_button = QPushButton("Refresh")
        self.anticheat_readiness_button = QPushButton("Anti-cheat readiness…")
        self.known_profiles_button = QPushButton("Known app profiles…")
        self.close_button = QPushButton("Close")
        self.auto_install_button.clicked.connect(self.install_automatically)
        self.add_button.clicked.connect(self.add_application)
        self.install_button.clicked.connect(self.install_program)
        self.run_button.clicked.connect(self.launch_selected)
        self.anticheat_button.clicked.connect(self.update_selected_anti_cheat_profile)
        self.game_fixes_button.clicked.connect(self.configure_selected_umu_game_profile)
        self.uninstall_button.clicked.connect(self.open_uninstaller)
        self.configure_button.clicked.connect(self.open_wine_configuration)
        self.winetricks_button.clicked.connect(self.open_winetricks)
        self.remove_button.clicked.connect(self.remove_selected)
        self.refresh_button.clicked.connect(self.refresh)
        self.anticheat_readiness_button.clicked.connect(self.show_anticheat_readiness)
        self.known_profiles_button.clicked.connect(self.show_known_app_profiles)
        self.close_button.clicked.connect(self.accept)
        actions.addWidget(self.auto_install_button)
        for button in (
            self.add_button, self.install_button, self.run_button,
            self.anticheat_button, self.game_fixes_button, self.remove_button,
        ):
            actions.addWidget(button)
        for button in (
            self.uninstall_button, self.configure_button, self.winetricks_button,
            self.anticheat_readiness_button, self.known_profiles_button,
            self.refresh_button, self.close_button,
        ):
            tools.addWidget(button)
        layout.addLayout(actions)
        layout.addLayout(tools)
        self.refresh()

    def _current_prefix(self) -> WinePrefix | None:
        name = self.prefix_combo.currentData()
        if not name:
            return None
        return next(
            (
                prefix for prefix in self.prefix_manager.list_prefixes()
                if prefix.name == name and prefix.state == "ready"
            ),
            None,
        )

    def _selected_application(self) -> WindowsApp | None:
        row = self.table.currentRow()
        if row < 0:
            return None
        item = self.table.item(row, 0)
        app_id = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not isinstance(app_id, str):
            return None
        try:
            return self.registry.get_application(app_id)
        except WindowsAppError:
            return None

    def refresh(self) -> None:
        try:
            prefixes = tuple(
                prefix for prefix in self.prefix_manager.list_prefixes()
                if prefix.state == "ready"
            )
            applications = self.registry.list_applications()
        except (WindowsAppError, PrefixManagerError, OSError) as error:
            self.status_label.setText(str(error)[:1200])
            self.prefix_combo.clear()
            self.table.setRowCount(0)
            self._selection_changed()
            return

        previous = self.prefix_combo.currentData()
        self.prefix_combo.blockSignals(True)
        self.prefix_combo.clear()
        for prefix in prefixes:
            self.prefix_combo.addItem(
                f"{prefix.name} ({prefix.architecture})",
                prefix.name,
            )
        previous_index = self.prefix_combo.findData(previous)
        if previous_index >= 0:
            self.prefix_combo.setCurrentIndex(previous_index)
        self.prefix_combo.blockSignals(False)

        self.table.setRowCount(len(applications))
        for row, app in enumerate(applications):
            name_item = QTableWidgetItem(app.name)
            name_item.setData(Qt.ItemDataRole.UserRole, app.app_id)
            self.table.setItem(row, 0, name_item)
            self.table.setItem(row, 1, QTableWidgetItem(app.prefix_name))
            self.table.setItem(row, 2, QTableWidgetItem(app.architecture))
            profile_label = ANTI_CHEAT_PROFILE_LABELS[app.anti_cheat]
            self.table.setItem(row, 3, QTableWidgetItem(profile_label))
            path = Path(app.executable)
            path_text = str(path) if path.is_file() else f"{path} (missing)"
            self.table.setItem(row, 4, QTableWidgetItem(path_text))

        self.status_label.setText(
            f"{len(applications)} registered app(s); {len(prefixes)} ready Wine prefix(es). "
            "Automatic setup creates a dedicated prefix, runs the installer, and discovers the app entry."
        )
        self._selection_changed()

    def _selection_changed(self, *_args) -> None:
        has_prefix = self._current_prefix() is not None
        has_app = self._selected_application() is not None
        self.auto_install_button.setEnabled(self._automatic_install_worker is None)
        self.add_button.setEnabled(has_prefix)
        self.install_button.setEnabled(has_prefix)
        self.run_button.setEnabled(has_app)
        self.anticheat_button.setEnabled(has_app)
        self.game_fixes_button.setEnabled(has_app)
        self.uninstall_button.setEnabled(has_prefix)
        self.configure_button.setEnabled(has_prefix)
        self.winetricks_button.setEnabled(has_prefix)
        self.remove_button.setEnabled(has_app)

    def _record_process(self, process) -> None:
        self._active_processes = [
            current for current in self._active_processes
            if current.poll() is None
        ]
        self._active_processes.append(process)


    def install_automatically(self) -> None:
        """Start the automatic new-app flow without manual prefix creation."""
        if self._automatic_install_worker is not None:
            return
        selected, _ = QFileDialog.getOpenFileName(
            self, "Choose a Windows application installer", str(Path.home()),
            "Windows installers (*.exe *.msi);;All files (*)",
        )
        if not selected:
            return
        installer = Path(selected)
        suggested_name = installer.stem[:64] or "Windows application"
        app_name, accepted = QInputDialog.getText(
            self, "Automatic Windows application setup", "Application name:",
            text=suggested_name,
        )
        if not accepted:
            return
        known_profile = lookup_known_app_profile(app_name) or lookup_known_app_profile(installer.stem)
        if known_profile is not None and not known_profile.compatibility_path_allowed:
            QMessageBox.warning(
                self,
                "Known application profile",
                known_profile.policy_message,
            )
            return
        try:
            normalized_name = WindowsAppRegistry.validate_name(app_name)
            WindowsAppAutoSetup.validate_installer(installer)
        except WindowsAppError as error:
            QMessageBox.warning(self, "Cannot set up application", str(error))
            return
        answer = QMessageBox.warning(
            self, "Automatic Windows application setup",
            "NexaOS will create a new dedicated 64-bit Wine environment, initialize it, "
            "run this installer, and discover the installed application automatically. "
            "The installer may still ask you to accept its license, sign in, or choose "
            "publisher-specific options. Windows programs currently run with your normal "
            "user permissions; a Wine prefix is not a security sandbox. Continue only "
            "with software from a source you trust.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return

        worker = _AutomaticInstallWorker(
            self.auto_setup, installer.resolve(strict=True), normalized_name
        )
        worker.completed.connect(self._automatic_install_completed)
        worker.failed.connect(self._automatic_install_failed)
        worker.finished.connect(self._automatic_install_finished)
        self._automatic_install_worker = worker
        self._selection_changed()
        self.status_label.setText(
            f"Preparing a dedicated Wine environment for '{normalized_name}'… "
            "The installer will open when setup is ready."
        )
        worker.start()

    def _launch_status_text(self, app: WindowsApp, prefix: WinePrefix) -> str:
        message = f"'{app.name}' was started using Wine prefix '{prefix.name}'."
        if app.umu_game_id and app.umu_store:
            message += (
                f" UMU game-fix metadata selected: {app.umu_game_id} "
                f"({app.umu_store}). This selects upstream fix data; it is not a compatibility verdict."
            )
        assessment = getattr(self.runner, "last_runtime_assessment", None)
        summary = getattr(assessment, "summary", None)
        if isinstance(summary, str) and summary:
            message += f" Managed-runtime assessment: {summary}"
        native_assessment = getattr(
            self.runner, "last_native_runtime_assessment", None
        )
        native_summary = getattr(native_assessment, "summary", None)
        if isinstance(native_summary, str) and native_summary:
            message += f" Native dependency assessment: {native_summary}"
        api_requirements = getattr(
            self.runner, "last_api_family_requirements", ()
        )
        api_families = sorted({
            item.family
            for item in api_requirements
            if isinstance(getattr(item, "family", None), str)
        })
        if api_families:
            message += (
                " Static PE API-family hints: "
                + ", ".join(api_families)
                + ". These indicate imported DLL dependencies only; actual API "
                "execution is not included."
            )
        dynamic_hints = getattr(
            self.runner, "last_dynamic_import_hints", None
        )
        if getattr(dynamic_hints, "has_dynamic_dependency_indicators", False):
            loader_apis = sorted({
                *getattr(dynamic_hints, "module_loading_apis", ()),
                *getattr(dynamic_hints, "procedure_lookup_apis", ()),
                *getattr(dynamic_hints, "module_lookup_apis", ()),
            }, key=str.casefold)
            message += (
                " Dynamic-dependency warning: the PE imports loader APIs ("
                + ", ".join(loader_apis)
                + "). The executable may load additional DLLs or resolve API "
                "functions at runtime; those targets are unknown to static "
                "inspection and require a controlled runtime trace."
            )
        return message

    def _automatic_install_completed(self, result: AutomaticInstallResult) -> None:
        self.refresh()
        prefix_index = self.prefix_combo.findData(result.prefix.name)
        if prefix_index >= 0:
            self.prefix_combo.setCurrentIndex(prefix_index)

        known_profile = lookup_known_app_profile(result.app_name)
        if known_profile is not None and not known_profile.compatibility_path_allowed:
            self.status_label.setText(
                f"{known_profile.display_name}: {known_profile.policy_message}"
            )
            QMessageBox.warning(
                self,
                "Known application profile blocks Wine registration",
                known_profile.policy_message,
            )
            return

        if not result.candidates:
            self.status_label.setText(
                f"'{result.app_name}' finished installing in '{result.prefix.name}', "
                "but no application entry point was found in the common installation "
                "folders. The prefix is ready; Add installed app can register a custom location."
            )
            QMessageBox.information(self, "Setup completed; app entry not detected", self.status_label.text())
            return

        options = [f"{candidate.name} — {candidate.executable}" for candidate in result.candidates]
        selected_option = options[0]
        if len(options) > 1:
            selected_option, accepted = QInputDialog.getItem(
                self, "Choose the main application",
                "NexaOS found these possible application entry points:",
                options, 0, False,
            )
            if not accepted:
                self.status_label.setText(
                    f"'{result.app_name}' is installed in '{result.prefix.name}'. "
                    "Registration was skipped; use Add installed app when ready."
                )
                return

        candidate = result.candidates[options.index(selected_option)]
        known_profile = (
            lookup_known_app_profile(result.app_name)
            or lookup_known_app_profile(candidate.name)
            or lookup_known_app_profile(Path(candidate.executable).stem)
        )
        if known_profile is not None and known_profile.compatibility_path_allowed and known_profile.anti_cheat_profile:
            anti_cheat = known_profile.anti_cheat_profile
        else:
            profile_labels = [
                ANTI_CHEAT_PROFILE_LABELS[key]
                for key in ANTI_CHEAT_PROFILE_VALUES
            ]
            selected_profile, accepted = QInputDialog.getItem(
                self,
                "Set anti-cheat compatibility",
                "Choose the known anti-cheat requirement for this application. Unknown is the safe default; community status does not prove publisher authorization.",
                profile_labels,
                0,
                False,
            )
            if not accepted:
                self.status_label.setText(
                    f"'{result.app_name}' is installed in '{result.prefix.name}', but registration was cancelled."
                )
                return
            anti_cheat = next(
                key for key in ANTI_CHEAT_PROFILE_VALUES
                if ANTI_CHEAT_PROFILE_LABELS[key] == selected_profile
            )
        try:
            app = self.registry.add_application(
                result.app_name, candidate.executable,
                result.prefix.name, result.prefix.architecture,
                anti_cheat=anti_cheat,
            )
        except WindowsAppError as error:
            QMessageBox.warning(
                self, "Application installed; registration needs attention",
                f"The installer finished and the prefix is ready, but NexaOS could "
                f"not register '{candidate.executable}': {error}",
            )
            return

        self.refresh()
        prefix_index = self.prefix_combo.findData(result.prefix.name)
        if prefix_index >= 0:
            self.prefix_combo.setCurrentIndex(prefix_index)
        self.status_label.setText(
            f"'{app.name}' is ready in its own Wine environment. "
            "NexaOS created the prefix and registered the application automatically."
        )
        if result.installer_returncode != 0:
            QMessageBox.warning(
                self, "Application detected; installer reported a warning",
                f"NexaOS found and registered the application, but the installer "
                f"process returned {result.installer_returncode}. Test the main workflow "
                "before treating installation as successful.",
            )
        launch_now = QMessageBox.question(
            self,
            "Windows application ready",
            f"'{app.name}' has been set up in its dedicated Wine environment. Launch it now?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if launch_now == QMessageBox.StandardButton.Yes:
            try:
                process = self.runner.launch_application(app, result.prefix)
                self._record_process(process)
                self.status_label.setText(self._launch_status_text(app, result.prefix))
            except WindowsAppError as error:
                QMessageBox.warning(self, "Application installed; launch failed", str(error))

    def _automatic_install_failed(self, message: str) -> None:
        self.status_label.setText(message[:1200])
        QMessageBox.warning(self, "Automatic setup did not complete", message[:1800])

    def _automatic_install_finished(self) -> None:
        worker = self._automatic_install_worker
        self._automatic_install_worker = None
        if worker is not None:
            worker.deleteLater()
        self._selection_changed()

    def closeEvent(self, event) -> None:
        worker = self._automatic_install_worker
        if worker is not None and worker.isRunning():
            event.ignore()
            self.status_label.setText(
                "Windows application setup is still running. Finish or close the installer before closing this manager."
            )
            return
        super().closeEvent(event)

    def add_application(self) -> None:
        prefix = self._current_prefix()
        if prefix is None:
            QMessageBox.information(
                self, "Create a Wine prefix",
                "Create a ready Wine prefix before adding a Windows application.",
            )
            return
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Choose an installed Windows application",
            str(Path.home()),
            "Windows applications (*.exe *.com);;All files (*)",
        )
        if not selected:
            return
        path = Path(selected)
        name, accepted = QInputDialog.getText(
            self, "Add Windows application", "Application name:", text=path.stem[:64]
        )
        if not accepted:
            return
        known_profile = lookup_known_app_profile(name) or lookup_known_app_profile(path.stem)
        if known_profile is not None and not known_profile.compatibility_path_allowed:
            QMessageBox.warning(
                self,
                "Known application profile",
                known_profile.policy_message,
            )
            return
        if known_profile is not None and known_profile.compatibility_path_allowed and known_profile.anti_cheat_profile:
            anti_cheat = known_profile.anti_cheat_profile
        else:
            profile_labels = [
                ANTI_CHEAT_PROFILE_LABELS[key]
                for key in ANTI_CHEAT_PROFILE_VALUES
            ]
            selected_profile, accepted = QInputDialog.getItem(
                self,
                "Set anti-cheat compatibility",
                "Choose the known anti-cheat requirement. Unknown is the safe default; do not select 'no anti-cheat' for a game unless that is verified.",
                profile_labels,
                0,
                False,
            )
            if not accepted:
                return
            anti_cheat = next(
                key for key in ANTI_CHEAT_PROFILE_VALUES
                if ANTI_CHEAT_PROFILE_LABELS[key] == selected_profile
            )
        try:
            app = self.registry.add_application(
                name, path, prefix.name, prefix.architecture, anti_cheat=anti_cheat
            )
        except WindowsAppError as error:
            QMessageBox.warning(self, "Could not add application", str(error))
            return
        self.refresh()
        QMessageBox.information(self, "Windows Applications", f"'{app.name}' was added.")

    def show_known_app_profiles(self) -> None:
        """Show reviewed, read-only app-specific compatibility decisions."""
        lines = [
            "These NexaOS records are separate from community game-status data.",
            "They describe the current launch policy, not a claim of application testing.",
            "",
        ]
        for profile in KNOWN_APPLICATION_PROFILES:
            anti_cheat = profile.anti_cheat_name or "Not applicable"
            lines.extend((
                f"{profile.display_name} — {profile.nexaos_state.replace('_', ' ').title()}",
                f"Execution route: {profile.runtime_target}",
                f"Windows compatibility path: {'allowed to test' if profile.compatibility_path_allowed else 'blocked'}",
                f"Anti-cheat: {anti_cheat}",
                profile.policy_message,
                "Evidence: " + "; ".join(profile.source_urls),
                "",
            ))
        QMessageBox.information(
            self,
            "Known application compatibility profiles",
            "\n".join(lines),
        )

    def show_anticheat_readiness(self) -> None:
        """Show read-only local EAC Linux v2 readiness; never changes host security."""
        try:
            from nexaos_anticheat_readiness import build_report
            report = build_report()
        except (ImportError, OSError, ValueError) as error:
            QMessageBox.warning(
                self,
                "Anti-cheat readiness unavailable",
                f"NexaOS could not inspect local EAC Linux v2 readiness: {error}",
            )
            return
        lines = [
            f"Overall state: {report['status'].replace('_', ' ').title()}",
            "",
        ]
        for item in report["checks"]:
            lines.append(f"[{item['status'].upper()}] {item['label']}: {item['detail']}")
        lines.extend((
            "",
            "This is a read-only local check, not Epic attestation or publisher approval.",
            "NexaOS does not change Secure Boot, TPM, kernel settings, or install vendor anti-cheat services.",
        ))
        message = "\n".join(lines)
        if report["status"] == "blocked":
            QMessageBox.warning(self, "EAC Linux v2 host readiness", message)
        else:
            QMessageBox.information(self, "EAC Linux v2 host readiness", message)

    def update_selected_anti_cheat_profile(self) -> None:
        app = self._selected_application()
        if app is None:
            return
        options = [
            ANTI_CHEAT_PROFILE_LABELS[key]
            for key in ANTI_CHEAT_PROFILE_VALUES
        ]
        current_label = ANTI_CHEAT_PROFILE_LABELS.get(
            app.anti_cheat,
            ANTI_CHEAT_PROFILE_LABELS["publisher_enablement_required"],
        )
        current_index = options.index(current_label)
        selected_label, accepted = QInputDialog.getItem(
            self,
            "Anti-cheat compatibility profile",
            "Set the requirement for this registered Windows title. This classifies the requirement; it does not create publisher approval.",
            options,
            current_index,
            False,
        )
        if not accepted:
            return
        anti_cheat = next(
            key for key in ANTI_CHEAT_PROFILE_VALUES
            if ANTI_CHEAT_PROFILE_LABELS[key] == selected_label
        )
        try:
            self.registry.update_anti_cheat_profile(app.app_id, anti_cheat)
        except WindowsAppError as error:
            QMessageBox.warning(self, "Could not update anti-cheat profile", str(error))
            return
        self.refresh()
        self.status_label.setText(
            f"Updated '{app.name}' anti-cheat profile: {selected_label}. "
            "Launch permission is still decided by NexaCompat's evidence checks."
        )

    def configure_selected_umu_game_profile(self) -> None:
        """Associate one exact title/store database entry with a registered workload."""
        app = self._selected_application()
        if app is None:
            return

        store_labels = {
            "amazon": "Amazon Games",
            "battlenet": "Battle.net",
            "ea": "EA app",
            "egs": "Epic Games",
            "gog": "GOG",
            "humble": "Humble",
            "itchio": "itch.io",
            "none": "Standalone / no store",
            "steam": "Steam",
            "ubisoft": "Ubisoft Connect",
            "umu": "UMU / other",
            "zoomplatform": "ZOOM Platform",
        }
        clear_label = "Clear the existing game-fix profile"
        options = [clear_label] + [store_labels[store] for store in SUPPORTED_UMU_STORES]
        selected_label, accepted = QInputDialog.getItem(
            self,
            "Game-specific Proton fixes",
            "Choose the exact store used by this game. Store identity matters; this does not change anti-cheat policy.",
            options,
            0,
            False,
        )
        if not accepted:
            return

        try:
            if selected_label == clear_label:
                self.registry.update_umu_game_profile(app.app_id, None, None, None, None)
                self.refresh()
                self.status_label.setText(
                    f"Removed the game-specific UMU profile for '{app.name}'. "
                    "NexaCompat will use its neutral UMU game ID."
                )
                return

            selected_store = next(
                store for store, label in store_labels.items()
                if label == selected_label
            )
            snapshot = self.umu_database_client.load()
        except (StopIteration, UmuGameDatabaseError, WindowsAppError) as error:
            QMessageBox.warning(
                self,
                "UMU game database unavailable",
                f"NexaOS could not load or apply the selected UMU metadata: {error}",
            )
            return

        matches = snapshot.find_exact(app.name, selected_store)
        if not matches:
            freshness = "stale cached data" if snapshot.stale else "the pinned upstream snapshot"
            QMessageBox.information(
                self,
                "No exact UMU database match",
                f"No exact title match for '{app.name}' in {selected_label} was found in {freshness}. "
                "No game ID was guessed or changed. The UMU catalogue is not a complete game list.",
            )
            return

        def entry_label(entry: UmuGameEntry) -> str:
            detail = f"{entry.title} · {entry.store} · {entry.codename} · {entry.umu_id}"
            if entry.note:
                detail += f" · {entry.note[:100]}"
            return detail

        labels = [entry_label(entry) for entry in matches]
        if len(matches) == 1:
            selected_entry = matches[0]
        else:
            chosen, accepted = QInputDialog.getItem(
                self,
                "Choose the exact database record",
                "Several exact records exist. Select the one matching the installed store build:",
                labels,
                0,
                False,
            )
            if not accepted:
                return
            selected_entry = matches[labels.index(chosen)]

        snapshot_note = (
            f" The cached snapshot is stale; pinned dataset date: {snapshot.updated}."
            if snapshot.stale
            else f" Dataset snapshot date: {snapshot.updated}."
        )
        answer = QMessageBox.question(
            self,
            "Apply game-specific Proton metadata",
            f"Use {selected_entry.umu_id} for '{app.name}' from {selected_entry.store}? "
            "UMU may apply an upstream Proton fix if one exists. This is metadata selection, "
            "not proof that the game works, and it never overrides publisher or anti-cheat restrictions."
            + snapshot_note,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return

        try:
            self.registry.update_umu_game_profile(
                app.app_id,
                selected_entry.umu_id,
                selected_entry.store,
                selected_entry.codename,
                snapshot.revision,
            )
        except WindowsAppError as error:
            QMessageBox.warning(self, "Could not save game-fix metadata", str(error))
            return

        self.refresh()
        self.status_label.setText(
            f"Selected UMU metadata {selected_entry.umu_id} ({selected_entry.store}) for '{app.name}'. "
            "The next UMU/Proton launch will pass this ID to the upstream fix system; "
            "this does not certify application compatibility."
        )

    def install_program(self) -> None:
        prefix = self._current_prefix()
        if prefix is None:
            QMessageBox.information(
                self, "Create a Wine prefix",
                "Create a ready Wine prefix before installing a Windows application.",
            )
            return
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Choose a Windows installer",
            str(Path.home()),
            "Windows installers (*.exe *.msi);;All files (*)",
        )
        if not selected:
            return
        answer = QMessageBox.warning(
            self,
            "Run Windows installer",
            "This installer will run through Wine with your current user permissions. "
            "Only continue with software from a source you trust. "
            "The installer will use the selected Wine prefix.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            process = self.runner.install_program(Path(selected), prefix)
            self._record_process(process)
        except WindowsAppError as error:
            QMessageBox.warning(self, "Installer could not start", str(error))
            return
        self.status_label.setText(
            f"Installer started in '{prefix.name}'. After it finishes, add the installed EXE to your app list."
        )

    def launch_selected(self) -> None:
        app = self._selected_application()
        if app is None:
            QMessageBox.information(self, "Select an application", "Select a registered application first.")
            return
        known_profile = lookup_known_app_profile(app.name)
        if known_profile is not None and not known_profile.compatibility_path_allowed:
            QMessageBox.warning(
                self,
                "Known application profile",
                known_profile.policy_message,
            )
            return
        prefix = next(
            (
                item for item in self.prefix_manager.list_prefixes()
                if item.name == app.prefix_name and item.state == "ready"
            ),
            None,
        )
        if prefix is None:
            QMessageBox.warning(self, "Wine prefix unavailable", "Repair or recreate the prefix for this application.")
            return
        try:
            repair_verbs = self.runner.compatibility_runtime_repair_verbs(
                app.executable, prefix
            )
        except WindowsAppError as error:
            QMessageBox.warning(self, "Application compatibility check failed", str(error))
            return
        if repair_verbs:
            answer = QMessageBox.question(
                self,
                "Missing Windows runtime components",
                "NexaOS detected missing Windows runtime prerequisites for "
                f"'{app.name}'. It can install the detected Visual C++, .NET, or "
                f"legacy DirectX helper components into the selected Wine prefix using these reviewed Winetricks verbs: "
                f"{', '.join(repair_verbs)}. This changes the prefix and may download "
                "publisher packages. Setup and license prompts will remain visible. "
                "The application will not launch until you finish the repair and select Run again. "
                "Continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer == QMessageBox.StandardButton.Yes:
                try:
                    process = self.runner.start_compatibility_runtime_repair(
                        app.executable, prefix
                    )
                    self._record_process(process)
                except WindowsAppError as error:
                    QMessageBox.warning(self, "Runtime repair could not start", str(error))
                    return
                self.status_label.setText(
                    f"Windows runtime dependency repair started for '{app.name}'. "
                    "Complete any publisher setup prompts, then select Run again; "
                    "NexaOS will reassess the prefix before launch."
                )
                return
        try:
            process = self.runner.launch_application(app, prefix)
            self._record_process(process)
        except WindowsAppError as error:
            QMessageBox.warning(self, "Application could not start", str(error))
            return
        self.status_label.setText(self._launch_status_text(app, prefix))

    def open_uninstaller(self) -> None:
        prefix = self._current_prefix()
        if prefix is None:
            return
        try:
            process = self.runner.open_wine_tool("uninstaller", prefix)
            self._record_process(process)
        except WindowsAppError as error:
            QMessageBox.warning(self, "Wine uninstaller unavailable", str(error))

    def open_wine_configuration(self) -> None:
        prefix = self._current_prefix()
        if prefix is None:
            return
        try:
            process = self.runner.open_wine_tool("winecfg", prefix)
            self._record_process(process)
        except WindowsAppError as error:
            QMessageBox.warning(self, "Wine configuration unavailable", str(error))

    def open_winetricks(self) -> None:
        prefix = self._current_prefix()
        if prefix is None:
            return
        try:
            process = self.runner.open_winetricks(prefix)
            self._record_process(process)
        except WindowsAppError as error:
            QMessageBox.warning(self, "Winetricks unavailable", str(error))

    def remove_selected(self) -> None:
        app = self._selected_application()
        if app is None:
            return
        answer = QMessageBox.question(
            self,
            "Remove application shortcut",
            f"Remove '{app.name}' from the NexaOS list? Its installed files and Wine prefix will not be deleted.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            self.registry.remove_application(app.app_id)
        except WindowsAppError as error:
            QMessageBox.warning(self, "Could not remove shortcut", str(error))
            return
        self.refresh()

    def manage_prefixes(self) -> None:
        dialog = WinePrefixDialog(self, manager=self.prefix_manager)
        dialog.exec()
        self.refresh()


__all__ = [
    "WindowsApp",
    "WindowsAppError",
    "WindowsAppRegistry",
    "WindowsAppRunner",
    "WindowsAppCandidate",
    "AutomaticInstallResult",
    "WindowsAppAutoSetup",
    "WindowsAppManagerDialog",
]
