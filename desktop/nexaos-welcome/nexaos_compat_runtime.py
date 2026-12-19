#!/usr/bin/env python3
"""NexaCompat JSON bridge for all Windows workloads.

This module only asks the fixed system policy helper for a plan. Actual
execution remains in reviewed runtime adapters; a missing or invalid planner
fails closed rather than silently bypassing NexaCompat.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from nexaos_runtime_manager import NexaRuntimeManager, UpstreamRuntimeComponents

SYSTEM_PATH = "/usr/bin:/usr/games:/bin"
DEFAULT_HELPER = Path("/usr/bin/nexa-compatctl")
DEFAULT_API_HELPER = Path("/usr/bin/nexa-compat")
MAX_RESPONSE_BYTES = 32 * 1024
MAX_RUNTIME_PROFILE_BYTES = 64 * 1024
_PROFILE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_WINDOWS_EXE_PATH = re.compile(r"^[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]+$")
_ALLOWED_VC_REDIST = {"2015-2022-x64", "2015-2022-x86"}
_ALLOWED_FONTS = {"corefonts", "tahoma", "arial", "segoe-ui"}


class NexaCompatError(RuntimeError):
    """NexaCompat could not produce a trustworthy runtime plan."""


@dataclass(frozen=True)
class CompatibilityPlan:
    status: str
    backend: str | None
    graphics: str | None
    launch_permitted: bool
    runtime_version: str | None = None
    vkd3d_no_descriptor_heap: bool = False
    software_fallback_llvmpipe: bool = False
    ntsync_device_accessible: bool = False
    ntsync_preferred: bool = False
    wow64: bool = False
    graphics_version: str | None = None
    selected_gpu: str | None = None
    prefix_directory: str | None = None
    resource_class: str | None = None
    lazy_prefix_creation: bool = True
    shared_read_only_runtime_bundle: bool = True
    isolation_required: bool = False
    sha256_verified: bool = False


@dataclass(frozen=True)
class LoadedWindowsRuntimeProfile:
    """Validated user profile. It supplies policy, never executable commands."""

    app_id: str
    architecture: str
    category: str
    anti_cheat: str
    executable: str
    core_policy: dict[str, object]
    dependencies: dict[str, object]
    use_bubblewrap: bool
    strict_sha256: bool


def _profile_mapping(value: object, expected: set[str], label: str) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != expected:
        raise NexaCompatError(f"The Windows runtime profile has an invalid {label} schema.")
    return value


def load_windows_runtime_profile(
    path: Path | str,
    *,
    expected_app_id: str,
    expected_architecture: str | None = None,
) -> LoadedWindowsRuntimeProfile:
    """Load a bounded, private TOML profile without following symlinks.

    The profile is an untrusted preference document. Its only authority is to
    narrow runtime choices; publisher approval and downloaded-artifact trust
    must still come from service-side evidence and verified runtime manifests.
    """
    selected = Path(path)
    if not selected.is_absolute() or not _PROFILE_ID.fullmatch(expected_app_id):
        raise NexaCompatError("The selected Windows runtime profile path or app ID is invalid.")

    descriptor = -1
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(selected, flags)
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.getuid()
            or before.st_mode & 0o022
            or before.st_size <= 0
            or before.st_size > MAX_RUNTIME_PROFILE_BYTES
        ):
            raise NexaCompatError(
                "The Windows runtime profile must be a bounded regular file owned by you and not writable by others."
            )
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            raw = stream.read(MAX_RUNTIME_PROFILE_BYTES + 1)
            after = os.fstat(stream.fileno())
        if (
            len(raw) > MAX_RUNTIME_PROFILE_BYTES
            or len(raw) != before.st_size
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        ):
            raise NexaCompatError("The Windows runtime profile changed or exceeded its size limit.")
        parsed = tomllib.loads(raw.decode("utf-8"))
    except NexaCompatError:
        raise
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise NexaCompatError("The Windows runtime profile could not be read safely.") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)

    root = _profile_mapping(
        parsed,
        {"schema_version", "app", "runtime", "graphics", "dependencies", "isolation"},
        "top-level",
    )
    if root["schema_version"] != 1 or isinstance(root["schema_version"], bool):
        raise NexaCompatError("Only Windows runtime profile schema version 1 is supported.")

    app = _profile_mapping(
        root["app"],
        {"id", "name", "executable", "arch", "category", "anti_cheat"},
        "app",
    )
    if not isinstance(app["id"], str) or app["id"] != expected_app_id:
        raise NexaCompatError("The Windows runtime profile app ID does not match the registered application.")
    if (
        not isinstance(app["name"], str)
        or not 1 <= len(app["name"].strip()) <= 128
        or not isinstance(app["executable"], str)
        or len(app["executable"]) > 512
        or not _WINDOWS_EXE_PATH.fullmatch(app["executable"])
        or not isinstance(app["arch"], str)
        or app["arch"] not in {"x86", "x86_64", "arm64"}
        or not isinstance(app["category"], str)
        or app["category"] not in {"app", "game"}
        or not isinstance(app["anti_cheat"], str)
        or app["anti_cheat"] not in {"none", "eac_v1", "eac_v2", "battleye", "windows_kernel_only"}
    ):
        raise NexaCompatError("The Windows runtime profile contains invalid application metadata.")
    if app["arch"] == "arm64":
        raise NexaCompatError(
            "ARM64 Windows execution is not enabled yet; a verified Box64/FEX runtime is required."
        )
    normalized_arch = "x64" if app["arch"] == "x86_64" else "x86"
    if expected_architecture is not None and normalized_arch != expected_architecture:
        raise NexaCompatError("The Windows runtime profile architecture does not match the inspected executable.")

    runtime = _profile_mapping(
        root["runtime"],
        {"preferred", "wine_version", "proton_version", "wow64", "windows_version", "ntsync_preferred"},
        "runtime",
    )
    if (
        not isinstance(runtime["preferred"], str)
        or runtime["preferred"] not in {"auto", "wine11", "wine12_rc", "proton_umu"}
        or not isinstance(runtime["wine_version"], str)
        or runtime["wine_version"] not in {"11.0", "12.0-rc3"}
        or not isinstance(runtime["proton_version"], str)
        or runtime["proton_version"] != "11.0-3"
        or not isinstance(runtime["windows_version"], str)
        or not isinstance(runtime["wow64"], bool)
        or not runtime["wow64"]
        or runtime["windows_version"] != "win10"
        or not isinstance(runtime["ntsync_preferred"], bool)
    ):
        raise NexaCompatError("The Windows runtime profile requests an unsupported runtime version or architecture mode.")
    if app["category"] == "app" and runtime["preferred"] == "proton_umu":
        raise NexaCompatError("Desktop application profiles must use the Wine runtime channel.")
    if app["category"] == "game" and runtime["preferred"] in {"wine11", "wine12_rc"}:
        raise NexaCompatError("Game profiles must use UMU/Proton or the automatic game policy.")

    graphics = _profile_mapping(
        root["graphics"],
        {"dxvk_version", "vkd3d_proton_version", "prefer_vulkan_1_3", "low_igpu_fallback", "software_fallback"},
        "graphics",
    )
    if (
        not isinstance(graphics["dxvk_version"], str)
        or graphics["dxvk_version"] != "3.2.1"
        or not isinstance(graphics["vkd3d_proton_version"], str)
        or graphics["vkd3d_proton_version"] != "3.2"
        or not isinstance(graphics["prefer_vulkan_1_3"], bool)
        or not isinstance(graphics["low_igpu_fallback"], str)
        or graphics["low_igpu_fallback"] not in {"disabled", "no_descriptor_heap"}
        or not isinstance(graphics["software_fallback"], str)
        or graphics["software_fallback"] not in {"wined3d", "llvmpipe"}
    ):
        raise NexaCompatError("The Windows runtime profile requests an unsupported graphics configuration.")

    dependencies = _profile_mapping(root["dependencies"], {"wine_mono", "vc_redist", "fonts"}, "dependencies")
    if (
        not isinstance(dependencies["wine_mono"], bool)
        or not isinstance(dependencies["vc_redist"], list)
        or len(dependencies["vc_redist"]) > 8
        or any(not isinstance(item, str) or item not in _ALLOWED_VC_REDIST for item in dependencies["vc_redist"])
        or len(set(dependencies["vc_redist"])) != len(dependencies["vc_redist"])
        or not isinstance(dependencies["fonts"], list)
        or len(dependencies["fonts"]) > 16
        or any(not isinstance(item, str) or item not in _ALLOWED_FONTS for item in dependencies["fonts"])
        or len(set(dependencies["fonts"])) != len(dependencies["fonts"])
    ):
        raise NexaCompatError("The Windows runtime profile contains an unsupported dependency request.")

    isolation = _profile_mapping(root["isolation"], {"prefix_mode", "use_bubblewrap", "strict_sha256"}, "isolation")
    if (
        not isinstance(isolation["prefix_mode"], str)
        or isolation["prefix_mode"] != "per_app"
        or not isinstance(isolation["use_bubblewrap"], bool)
        or not isolation["use_bubblewrap"]
        or isolation["strict_sha256"] is not True
    ):
        raise NexaCompatError("The Windows runtime profile must require private per-app prefixes, bubblewrap, and SHA-256 verification.")

    anti_cheat_policy = {
        "none": "not_required",
        # A user-authored profile cannot prove publisher enablement.
        "eac_v1": "publisher_enablement_required",
        "battleye": "publisher_enablement_required",
        "eac_v2": "easy_anti_cheat_linux_v2",
        "windows_kernel_only": "kernel_mode_driver_required",
    }[app["anti_cheat"]]
    core_policy = {
        "schema_version": 1,
        "category": "application" if app["category"] == "app" else "game",
        "preferred": runtime["preferred"],
        "wine_version": runtime["wine_version"],
        "proton_version": runtime["proton_version"],
        "wow64": runtime["wow64"],
        "dxvk_version": graphics["dxvk_version"],
        "vkd3d_proton_version": graphics["vkd3d_proton_version"],
        "prefer_vulkan_1_3": graphics["prefer_vulkan_1_3"],
        "low_igpu_fallback": graphics["low_igpu_fallback"],
        "software_fallback": "wine_d3d" if graphics["software_fallback"] == "wined3d" else "llvm_pipe",
        "ntsync_preferred": runtime["ntsync_preferred"],
    }
    return LoadedWindowsRuntimeProfile(
        app_id=app["id"],
        architecture=normalized_arch,
        category=app["category"],
        anti_cheat=anti_cheat_policy,
        executable=app["executable"],
        core_policy=core_policy,
        dependencies=dict(dependencies),
        use_bubblewrap=isolation["use_bubblewrap"],
        strict_sha256=isolation["strict_sha256"],
    )


@dataclass(frozen=True)
class ApiCoverageAssessment:
    """Exact-runtime evidence assessment; never a generic compatibility promise."""

    state: str
    covered: tuple[str, ...]
    partial: tuple[str, ...]
    unavailable: tuple[str, ...]
    unverified: tuple[str, ...]


class NexaCompatClient:
    """Call the fixed NexaCompat planner with bounded, versioned JSON."""

    def __init__(
        self,
        executable: Path | str = DEFAULT_HELPER,
        process_runner: Callable = subprocess.run,
        timeout_seconds: float = 5.0,
        api_executable: Path | str | None = None,
    ) -> None:
        self.executable = Path(executable)
        self.api_executable = Path(api_executable) if api_executable is not None else (
            self.executable if self.executable != DEFAULT_HELPER else DEFAULT_API_HELPER
        )
        self._process_runner = process_runner
        self.timeout_seconds = timeout_seconds

    def _resolve_helper(self, executable: Path | None = None) -> Path:
        selected = self.executable if executable is None else Path(executable)
        try:
            info = selected.lstat()
        except OSError as error:
            raise NexaCompatError(
                "The NexaCompat service client is not installed. Repair the NexaOS compatibility components."
            ) from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise NexaCompatError("The NexaCompat policy engine is not a regular system executable.")
        if info.st_mode & 0o022 or not os.access(selected, os.X_OK):
            raise NexaCompatError("The NexaCompat service client has unsafe permissions or is not executable.")
        if selected.is_relative_to(Path("/usr/bin")) and info.st_uid != 0:
            raise NexaCompatError("A system NexaCompat helper must be owned by root.")
        try:
            resolved = selected.resolve(strict=True)
        except OSError as error:
            raise NexaCompatError("The NexaCompat service client could not be resolved.") from error
        if resolved != selected.absolute():
            raise NexaCompatError("The NexaCompat service client path changed unexpectedly.")
        return resolved

    @staticmethod
    def _is_executable(path: Path) -> bool:
        try:
            info = path.lstat()
        except OSError:
            return False
        return (
            not stat.S_ISLNK(info.st_mode)
            and stat.S_ISREG(info.st_mode)
            and os.access(path, os.X_OK)
        )

    @staticmethod
    def _find_system_executable(names: tuple[str, ...], system_path: str) -> Path | None:
        for name in names:
            candidate = shutil.which(name, path=system_path)
            if not candidate:
                continue
            try:
                resolved = Path(candidate).resolve(strict=True)
            except OSError:
                continue
            if NexaCompatClient._is_executable(resolved):
                return resolved
        return None

    @staticmethod
    def discover_proton_tools(home: Path) -> tuple[Path, ...]:
        """Discover complete Steam-compatible Proton tools without executing them."""
        roots = (
            home / ".steam" / "root",
            home / ".local" / "share" / "Steam",
            home / ".var" / "app" / "com.valvesoftware.Steam"
            / ".local" / "share" / "Steam",
        )
        discovered: dict[str, Path] = {}
        for steam_root in roots:
            candidate_groups = (
                steam_root / "steamapps" / "common",
                steam_root / "compatibilitytools.d",
            )
            for parent in candidate_groups:
                try:
                    entries = sorted(parent.iterdir(), key=lambda item: item.name.casefold())
                except OSError:
                    continue
                for directory in entries:
                    try:
                        info = directory.lstat()
                    except OSError:
                        continue
                    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                        continue
                    entrypoint = directory / "proton"
                    manifest = (
                        directory / "toolmanifest.vdf",
                        directory / "compatibilitytool.vdf",
                    )
                    if (
                        NexaCompatClient._is_executable(entrypoint)
                        and any(item.is_file() and not item.is_symlink() for item in manifest)
                    ):
                        discovered[str(directory)] = directory
        return tuple(sorted(discovered.values(), key=lambda item: str(item).casefold()))

    @classmethod
    def detect_runtime_inventory(
        cls,
        home: Path | None = None,
        system_path: str = SYSTEM_PATH,
        runtime_components: UpstreamRuntimeComponents | None = None,
        runtime_manager: NexaRuntimeManager | None = None,
    ) -> list[dict[str, object]]:
        """Return only adapters with verified host components and capabilities."""
        user_home = Path(home) if home is not None else Path.home()
        manager = runtime_manager or NexaRuntimeManager()
        components = runtime_components or manager.inspect_upstream_components()
        wine = cls._find_system_executable(("wine", "wine64"), system_path)
        steam = cls._find_system_executable(("steam",), system_path)
        umu_candidate = cls._find_system_executable(("umu-run",), system_path)
        verified_umu = getattr(manager, "verified_umu_executable", None)
        verified_umu_path = verified_umu() if callable(verified_umu) else None
        umu = None
        if umu_candidate is not None and verified_umu_path is not None:
            try:
                trusted_umu_path = Path(verified_umu_path).resolve(strict=True)
            except OSError:
                trusted_umu_path = None
            if trusted_umu_path == umu_candidate:
                umu = umu_candidate
        proton_tools = cls.discover_proton_tools(user_home)

        backends: list[dict[str, object]] = []
        if wine is not None:
            # Runtime identity comes from the installed Wine binary and dpkg,
            # while WoW64 is separately proven from matching i386/amd64 packages.
            wine_version_probe = getattr(manager, "verified_wine_version", None)
            wine_version = wine_version_probe() if callable(wine_version_probe) else None
            wow64_probe = getattr(manager, "verified_wine_wow64_available", None)
            wow64_available = bool(wow64_probe()) if callable(wow64_probe) else False
            dxvk_version_probe = getattr(manager, "verified_dxvk_version", None)
            dxvk_version = dxvk_version_probe() if callable(dxvk_version_probe) else None
            host_supports_dxvk = getattr(manager, "host_supports_dxvk", None)
            vulkan_probe = getattr(manager, "host_supports_vulkan_13", None)
            vulkan_1_3 = bool(vulkan_probe()) if callable(vulkan_probe) else False
            dxvk_available = bool(host_supports_dxvk()) if callable(host_supports_dxvk) else False
            backends.append({
                "kind": "wine",
                "wine_d3d_available": True,
                "dxvk_available": dxvk_available,
                "vkd3d_proton_available": (
                    components.vkd3d_proton_available and dxvk_available
                ),
                "runtime_version": wine_version,
                "proton_version": None,
                "dxvk_version": dxvk_version,
                "vkd3d_proton_version": (
                    components.vkd3d_proton_version
                    if components.vkd3d_proton_available
                    else None
                ),
                "verified": wine_version is not None,
                "wow64_available": wow64_available,
                "low_vram_integrated_gpu": False,
                "vulkan_1_3": vulkan_1_3,
            })
        if steam is not None and proton_tools:
            backends.append({
                "kind": "steam_proton",
                "wine_d3d_available": False,
                "dxvk_available": False,
                "vkd3d_proton_available": False,
                "runtime_version": None,
                "proton_version": None,
                "dxvk_version": None,
                "vkd3d_proton_version": None,
                "verified": False,
                "wow64_available": False,
                "low_vram_integrated_gpu": False,
                "vulkan_1_3": False,
            })
        if umu is not None and components.umu_available:
            # UMU's installed launcher package is not proof of a Proton tool
            # version. Only the full root-owned, hash-verified Proton manifest
            # may populate profile-pinned Proton fields.
            host_vulkan = getattr(manager, "host_supports_vulkan_13", None)
            vulkan_1_3 = bool(host_vulkan()) if callable(host_vulkan) else False
            proton_version_probe = getattr(manager, "verified_proton_version", None)
            proton_version = proton_version_probe() if callable(proton_version_probe) else None
            proton_wow64_probe = getattr(manager, "verified_proton_wow64_available", None)
            proton_wow64_available = bool(proton_wow64_probe()) if callable(proton_wow64_probe) else False
            proton_graphics_probe = getattr(manager, "verified_proton_graphics_versions", None)
            proton_dxvk, proton_vkd3d = (
                proton_graphics_probe()
                if callable(proton_graphics_probe)
                else (None, None)
            )
            proton_root_probe = getattr(manager, "verified_proton_runtime", None)
            proton_root = proton_root_probe() if callable(proton_root_probe) else None
            backends.append({
                "kind": "umu_proton",
                "wine_d3d_available": True,
                # Legacy UMU policy may use its managed graphics stack without
                # claiming a pinned Proton version. Profile-driven policy also
                # requires verified=True and exact manifest versions below.
                "dxvk_available": vulkan_1_3,
                "vkd3d_proton_available": vulkan_1_3,
                "runtime_version": None,
                "proton_version": proton_version,
                "dxvk_version": proton_dxvk,
                "vkd3d_proton_version": proton_vkd3d,
                "verified": proton_root is not None and proton_version is not None,
                "wow64_available": proton_wow64_available,
                "low_vram_integrated_gpu": False,
                "vulkan_1_3": vulkan_1_3,
            })
        return backends

    def plan_execution_profile(
        self,
        application_id: str,
        application_version: str | None = None,
    ) -> CompatibilityPlan:
        """Ask the service to plan one title from its signed profile catalogue.

        The desktop submits only a catalogue selector. Runtime artifacts,
        graphics capabilities, host security checks, and anti-cheat evidence
        are service-owned and are never accepted from the UI.
        """
        if not isinstance(application_id, str) or not _PROFILE_ID.fullmatch(application_id):
            raise NexaCompatError("The NexaCompat application profile ID is invalid.")
        if application_version is not None and (
            not isinstance(application_version, str)
            or not application_version
            or len(application_version) > 64
            or any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-" for character in application_version)
        ):
            raise NexaCompatError("The NexaCompat application version is invalid.")

        helper = self._resolve_helper()
        command = [str(helper), "plan-execution", application_id]
        if application_version is not None:
            command.append(application_version)
        environment = {
            "HOME": str(Path.home()),
            "PATH": SYSTEM_PATH,
            "LANG": os.environ.get("LANG", "C.UTF-8"),
        }
        try:
            result = self._process_runner(
                command,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                env=environment,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise NexaCompatError("The NexaCompat execution planner timed out.") from error
        except OSError as error:
            raise NexaCompatError(f"Could not contact the NexaCompat service client: {error}") from error

        stdout = result.stdout if isinstance(result.stdout, str) else ""
        stderr = result.stderr if isinstance(result.stderr, str) else ""
        if len(stdout.encode("utf-8", errors="replace")) > MAX_RESPONSE_BYTES:
            raise NexaCompatError("The NexaCompat execution plan exceeded its response size limit.")
        # Exit code 3 is the CLI's documented status for a valid, blocked plan.
        # Other nonzero results mean the request or service failed before a plan
        # could be produced. Human-readable messages belong on stderr.
        if result.returncode not in {0, 3}:
            detail = stderr.strip()[:512]
            raise NexaCompatError(
                "The NexaCompat service did not return an execution plan."
                + (f" {detail}" if detail else "")
            )
        try:
            raw_plan = json.loads(stdout)
        except json.JSONDecodeError as error:
            detail = stderr.strip()[:512]
            raise NexaCompatError(
                "The NexaCompat service returned invalid execution-plan JSON."
                + (f" {detail}" if detail else "")
            ) from error

        expected_fields = {
            "decision",
            "backend",
            "runtime_version",
            "graphics",
            "graphics_version",
            "selected_gpu",
            "prefix_plan",
            "wow64",
            "ntsync_device_accessible",
            "ntsync_preferred",
            "vkd3d_no_descriptor_heap",
            "lazy_prefix_creation",
            "shared_read_only_runtime_bundle",
            "isolation_required",
            "sha256_verified",
            "resource_class",
            "reasons",
        }
        if not isinstance(raw_plan, dict) or set(raw_plan) != expected_fields:
            raise NexaCompatError("The NexaCompat service returned an invalid execution-plan schema.")

        decision = raw_plan["decision"]
        backend = raw_plan["backend"]
        graphics = raw_plan["graphics"]
        runtime_version = raw_plan["runtime_version"]
        graphics_version = raw_plan["graphics_version"]
        selected_gpu = raw_plan["selected_gpu"]
        resource_class = raw_plan["resource_class"]
        prefix_plan = raw_plan["prefix_plan"]
        boolean_fields = (
            "wow64",
            "ntsync_device_accessible",
            "ntsync_preferred",
            "vkd3d_no_descriptor_heap",
            "lazy_prefix_creation",
            "shared_read_only_runtime_bundle",
            "isolation_required",
            "sha256_verified",
        )
        if (
            not isinstance(decision, str)
            or decision not in {
                "ready",
                "invalid_workload",
                "invalid_execution_profile",
                "runtime_unavailable",
                "runtime_integrity_failure",
                "graphics_unavailable",
                "sandbox_unavailable",
                "needs_publisher_enablement",
                "needs_anti_cheat_verification",
                "blocked_kernel_mode_driver",
                "needs_eac_linux_v2_host_readiness",
                "needs_eac_linux_v2_service_setup",
                "unsupported_windows_kernel_driver",
            }
            or backend is not None and (not isinstance(backend, str) or backend not in {"wine", "umu_proton"})
            or graphics is not None and (not isinstance(graphics, str) or graphics not in {"none", "wine_d3d", "dxvk", "vkd3d_proton", "llvm_pipe"})
            or runtime_version is not None and not isinstance(runtime_version, str)
            or graphics_version is not None and not isinstance(graphics_version, str)
            or selected_gpu is not None and not isinstance(selected_gpu, str)
            or not isinstance(resource_class, str) or resource_class not in {"constrained", "balanced", "unknown"}
            or (decision == "ready" and not isinstance(prefix_plan, dict))
            or not isinstance(raw_plan["reasons"], list)
            or not all(isinstance(raw_plan[field], bool) for field in boolean_fields)
        ):
            raise NexaCompatError("The NexaCompat service returned invalid execution-plan fields.")

        prefix_directory = None
        if prefix_plan is not None:
            if (
                not isinstance(prefix_plan, dict)
                or set(prefix_plan) != {"directory_name", "scope"}
                or not isinstance(prefix_plan["directory_name"], str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", prefix_plan["directory_name"])
                or prefix_plan["scope"] != "per_application_backend_and_architecture"
            ):
                raise NexaCompatError("The NexaCompat service returned an invalid isolated-prefix plan.")
            prefix_directory = prefix_plan["directory_name"]

        launch_permitted = decision == "ready"
        if (result.returncode == 0) != launch_permitted:
            raise NexaCompatError("The NexaCompat CLI exit status disagrees with its execution decision.")

        return CompatibilityPlan(
            status=decision,
            backend=backend,
            graphics=graphics,
            launch_permitted=launch_permitted,
            runtime_version=runtime_version,
            vkd3d_no_descriptor_heap=raw_plan["vkd3d_no_descriptor_heap"],
            software_fallback_llvmpipe=graphics == "llvm_pipe",
            ntsync_device_accessible=raw_plan["ntsync_device_accessible"],
            ntsync_preferred=raw_plan["ntsync_preferred"],
            wow64=raw_plan["wow64"],
            graphics_version=graphics_version,
            selected_gpu=selected_gpu,
            prefix_directory=prefix_directory,
            resource_class=resource_class,
            lazy_prefix_creation=raw_plan["lazy_prefix_creation"],
            shared_read_only_runtime_bundle=raw_plan["shared_read_only_runtime_bundle"],
            isolation_required=raw_plan["isolation_required"],
            sha256_verified=raw_plan["sha256_verified"],
        )

    def _run_plan(
        self,
        workload: str,
        graphics: str,
        anti_cheat: str,
        backends: list[dict[str, object]],
        eac_linux_v2: dict[str, object] | None = None,
        runtime_profile: object | None = None,
        ntsync_accessible: bool = False,
        *,
        application_id: str | None = None,
        application_version: str | None = None,
    ) -> CompatibilityPlan:
        """Compatibility shim that never trusts caller-supplied policy inputs."""
        selected_id = application_id or getattr(runtime_profile, "app_id", None)
        selected_version = application_version or getattr(runtime_profile, "application_version", None)
        if selected_id is None:
            raise NexaCompatError(
                "A signed NexaCompat execution profile is required; local runtime inventory cannot authorize launch."
            )
        return self.plan_execution_profile(selected_id, selected_version)

    def assess_windows_api_profile(
        self,
        *,
        required_families: tuple[str, ...] | list[str],
        runtime: str,
        runtime_version: str,
        architecture: str,
        evidence: tuple[dict[str, object], ...] | list[dict[str, object]] = (),
    ) -> ApiCoverageAssessment:
        """Assess PE-derived API families against evidence for one exact runtime.

        Missing evidence is returned as unverified. This diagnostic never changes
        the launch decision and cannot promote an import hint into a support claim.
        """
        if (
            not isinstance(required_families, (tuple, list))
            or not required_families
            or len(required_families) > 128
        ):
            raise NexaCompatError("The Windows API profile contains an invalid family list.")
        for family in required_families:
            if (
                not isinstance(family, str)
                or not family
                or len(family) > 64
                or not family[0].islower()
                or any(character not in "abcdefghijklmnopqrstuvwxyz0123456789_" for character in family)
            ):
                raise NexaCompatError("The Windows API profile contains an invalid family identifier.")

        for label, value, maximum in (
            ("runtime", runtime, 64),
            ("runtime version", runtime_version, 128),
            ("architecture", architecture, 32),
        ):
            if not isinstance(value, str) or not value.strip() or len(value) > maximum:
                raise NexaCompatError(f"The Windows API profile has an invalid {label}.")

        if not isinstance(evidence, (tuple, list)) or len(evidence) > 512:
            raise NexaCompatError("The Windows API evidence list is invalid or too large.")
        expected_evidence_fields = {
            "family", "status", "runtime", "runtime_version", "architecture", "evidence_ref"
        }
        allowed_statuses = {"available", "partial", "unavailable", "unknown"}
        normalized_evidence: list[dict[str, object]] = []
        for item in evidence:
            if not isinstance(item, dict) or set(item) != expected_evidence_fields:
                raise NexaCompatError("A Windows API evidence record has an invalid schema.")
            family = item["family"]
            status = item["status"]
            evidence_runtime = item["runtime"]
            evidence_version = item["runtime_version"]
            evidence_architecture = item["architecture"]
            evidence_ref = item["evidence_ref"]
            if (
                not isinstance(family, str)
                or not family
                or len(family) > 64
                or any(character not in "abcdefghijklmnopqrstuvwxyz0123456789_" for character in family)
                or not isinstance(status, str)
                or status not in allowed_statuses
                or not isinstance(evidence_runtime, str)
                or not evidence_runtime.strip()
                or len(evidence_runtime) > 64
                or not isinstance(evidence_version, str)
                or not evidence_version.strip()
                or len(evidence_version) > 128
                or not isinstance(evidence_architecture, str)
                or not evidence_architecture.strip()
                or len(evidence_architecture) > 32
                or evidence_ref is not None
                and (not isinstance(evidence_ref, str) or not evidence_ref.strip() or len(evidence_ref) > 2048)
            ):
                raise NexaCompatError("A Windows API evidence record contains invalid fields.")
            normalized_evidence.append(item)

        payload = {
            "protocol_version": 1,
            "profile": {
                "required": list(required_families),
                "target": {
                    "runtime": runtime,
                    "runtime_version": runtime_version,
                    "architecture": architecture,
                },
            },
            "evidence": normalized_evidence,
        }
        encoded = json.dumps(payload, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > 64 * 1024:
            raise NexaCompatError("The Windows API profile request exceeded its size limit.")

        helper = self._resolve_helper(self.api_executable)
        environment = {
            "HOME": str(Path.home()),
            "PATH": SYSTEM_PATH,
            "LANG": os.environ.get("LANG", "C.UTF-8"),
        }
        try:
            result = self._process_runner(
                [str(helper), "assess-profile"],
                input=encoded,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                env=environment,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise NexaCompatError("The Windows API evidence assessment timed out.") from error
        except OSError as error:
            raise NexaCompatError(f"Could not run the Windows API evidence assessor: {error}") from error

        stdout = result.stdout if isinstance(result.stdout, str) else ""
        if len(stdout.encode("utf-8", errors="replace")) > MAX_RESPONSE_BYTES:
            raise NexaCompatError("The Windows API evidence response exceeded its size limit.")
        if result.returncode != 0:
            raise NexaCompatError("The NexaCompat evidence assessor rejected the profile.")
        try:
            response = json.loads(stdout)
        except json.JSONDecodeError as error:
            raise NexaCompatError("The NexaCompat evidence assessor returned invalid JSON.") from error
        if not isinstance(response, dict) or response.get("protocol_version") != 1:
            raise NexaCompatError("The NexaCompat evidence response has an unsupported protocol version.")
        raw_assessment = response.get("assessment")
        fields = ("covered", "partial", "unavailable", "unverified")
        if not isinstance(raw_assessment, dict) or raw_assessment.get("state") not in {
            "fully_covered", "partially_covered", "blocked", "unverified"
        }:
            raise NexaCompatError("The NexaCompat evidence response is missing a valid assessment.")
        values: dict[str, tuple[str, ...]] = {}
        for field in fields:
            value = raw_assessment.get(field)
            if (
                not isinstance(value, list)
                or any(not isinstance(item, str) for item in value)
                or any(item not in required_families for item in value)
            ):
                raise NexaCompatError("The NexaCompat evidence response contains invalid family results.")
            values[field] = tuple(value)
        return ApiCoverageAssessment(
            state=raw_assessment["state"],
            covered=values["covered"],
            partial=values["partial"],
            unavailable=values["unavailable"],
            unverified=values["unverified"],
        )

    def plan_windows_workload(
        self,
        *,
        home: Path | None = None,
        anti_cheat: str = "unknown",
        graphics: str = "none",
        system_path: str = SYSTEM_PATH,
        runtime_components: UpstreamRuntimeComponents | None = None,
        runtime_manager: NexaRuntimeManager | None = None,
        eac_linux_v2_host: dict[str, str] | None = None,
        publisher_evidence: dict[str, object] | None = None,
        runtime_profile: LoadedWindowsRuntimeProfile | None = None,
    ) -> CompatibilityPlan:
        """Plan through NexaCompat's signed catalogue and service-owned probes.

        home, anti-cheat, graphics, local runtime candidates and EAC host
        assertions are retained only for source compatibility. None can
        influence the authoritative service decision.
        """
        if runtime_profile is None:
            raise NexaCompatError(
                "No signed NexaCompat application profile is selected. Register or select a title in the trusted compatibility catalogue."
            )
        return self.plan_execution_profile(
            runtime_profile.app_id,
            getattr(runtime_profile, "application_version", None),
        )

    def plan_desktop_application(self, wine_executable: Path | str) -> CompatibilityPlan:
        """Legacy alias for the unified Windows-workload planner using Wine."""
        wine_path = Path(wine_executable)
        backends = []
        if self._is_executable(wine_path):
            backends.append({
                "kind": "wine",
                "wine_d3d_available": True,
                "dxvk_available": self._is_executable(Path("/usr/bin/dxvk-setup")),
                "vkd3d_proton_available": Path("/usr/share/wine/vkd3d-proton").is_dir(),
            })
        return self._run_plan(
            "windows_application", "none", "not_required", backends
        )

    def plan_steam_game(
        self,
        *,
        home: Path | None = None,
        anti_cheat: str = "unknown",
        graphics: str = "none",
        system_path: str = SYSTEM_PATH,
        runtime_components: UpstreamRuntimeComponents | None = None,
        runtime_manager: NexaRuntimeManager | None = None,
    ) -> CompatibilityPlan:
        """Plan a Steam title only when Steam and a complete Proton tool are detected."""
        inventory = self.detect_runtime_inventory(
            home, system_path, runtime_components, runtime_manager
        )
        backends = [item for item in inventory if item["kind"] == "steam_proton"]
        return self._run_plan("windows_application", graphics, anti_cheat, backends)

    def plan_non_steam_game(
        self,
        *,
        home: Path | None = None,
        anti_cheat: str = "unknown",
        graphics: str = "none",
        system_path: str = SYSTEM_PATH,
        runtime_components: UpstreamRuntimeComponents | None = None,
        runtime_manager: NexaRuntimeManager | None = None,
    ) -> CompatibilityPlan:
        """Plan a Windows workload through the verified UMU/Proton adapter."""
        inventory = self.detect_runtime_inventory(
            home, system_path, runtime_components, runtime_manager
        )
        backends = [
            item for item in inventory
            if item["kind"] == "umu_proton"
        ]
        return self._run_plan("windows_application", graphics, anti_cheat, backends)
