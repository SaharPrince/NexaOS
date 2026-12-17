#!/usr/bin/env python3
"""NexaCompat JSON bridge for all Windows workloads.

This module only asks the fixed system policy helper for a plan. Actual
execution remains in reviewed runtime adapters; a missing or invalid planner
fails closed rather than silently bypassing NexaCompat.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from nexaos_runtime_manager import NexaRuntimeManager, UpstreamRuntimeComponents

SYSTEM_PATH = "/usr/bin:/usr/games:/bin"
DEFAULT_HELPER = Path("/usr/lib/nexaos/nexa-compat")
MAX_RESPONSE_BYTES = 32 * 1024


class NexaCompatError(RuntimeError):
    """NexaCompat could not produce a trustworthy runtime plan."""


@dataclass(frozen=True)
class CompatibilityPlan:
    status: str
    backend: str | None
    graphics: str | None
    launch_permitted: bool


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
    ) -> None:
        self.executable = Path(executable)
        self._process_runner = process_runner
        self.timeout_seconds = timeout_seconds

    def _resolve_helper(self) -> Path:
        try:
            info = self.executable.lstat()
        except OSError as error:
            raise NexaCompatError(
                "The NexaCompat policy engine is not installed. Repair the NexaOS compatibility components."
            ) from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise NexaCompatError("The NexaCompat policy engine is not a regular system executable.")
        if info.st_mode & 0o022 or not os.access(self.executable, os.X_OK):
            raise NexaCompatError("The NexaCompat policy engine has unsafe permissions or is not executable.")
        try:
            resolved = self.executable.resolve(strict=True)
        except OSError as error:
            raise NexaCompatError("The NexaCompat policy engine could not be resolved.") from error
        if resolved != self.executable.absolute():
            raise NexaCompatError("The NexaCompat policy engine path changed unexpectedly.")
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
            # A package or setup executable alone is not proof that this GPU
            # exposes a usable Vulkan device. VKD3D here also depends on DXVK's
            # shared DXGI prefix setup, so do not advertise it without DXVK.
            host_supports_dxvk = getattr(manager, "host_supports_dxvk", None)
            dxvk_available = bool(host_supports_dxvk()) if callable(host_supports_dxvk) else False
            backends.append({
                "kind": "wine",
                "wine_d3d_available": True,
                "dxvk_available": dxvk_available,
                "vkd3d_proton_available": (
                    components.vkd3d_proton_available and dxvk_available
                ),
            })
        if steam is not None and proton_tools:
            backends.append({
                "kind": "steam_proton",
                "wine_d3d_available": False,
                "dxvk_available": False,
                "vkd3d_proton_available": False,
            })
        if umu is not None and components.umu_available:
            # UMU manages its own Proton distribution, including DXVK and
            # VKD3D-Proton. Do not confuse the verified launcher package with
            # a usable graphics device: require Vulkan on the host first.
            host_vulkan = getattr(manager, "host_supports_vulkan_13", None)
            proton_graphics = bool(host_vulkan()) if callable(host_vulkan) else False
            backends.append({
                "kind": "umu_proton",
                "wine_d3d_available": True,
                "dxvk_available": proton_graphics,
                "vkd3d_proton_available": proton_graphics,
            })
        return backends

    def _run_plan(
        self,
        workload: str,
        graphics: str,
        anti_cheat: str,
        backends: list[dict[str, object]],
        eac_linux_v2: dict[str, object] | None = None,
    ) -> CompatibilityPlan:
        legacy_workloads = {"desktop_application", "steam_game", "non_steam_game"}
        if workload in legacy_workloads:
            workload = "windows_application"
        allowed_graphics = {"none", "direct3d8_to11", "direct3d9_to11", "direct3d12"}
        allowed_anti_cheat = {
            "not_required",
            "user_mode_linux_module_enabled",
            "easy_anti_cheat_linux_v2",
            "publisher_enablement_required",
            "kernel_mode_driver_required",
            "unknown",
        }
        if workload != "windows_application" or graphics not in allowed_graphics:
            raise NexaCompatError("The requested NexaCompat workload or graphics requirement is invalid.")
        if anti_cheat not in allowed_anti_cheat:
            raise NexaCompatError("The requested anti-cheat requirement is invalid.")

        payload = {
            "protocol_version": 1,
            "request": {
                "workload": workload,
                "graphics": graphics,
                "anti_cheat": anti_cheat,
            },
            "inventory": {"backends": backends},
        }
        if eac_linux_v2 is not None:
            payload["eac_linux_v2"] = eac_linux_v2
        helper = self._resolve_helper()
        environment = {
            "HOME": str(Path.home()),
            "PATH": SYSTEM_PATH,
            "LANG": os.environ.get("LANG", "C.UTF-8"),
        }
        try:
            result = self._process_runner(
                [str(helper), "plan"],
                input=json.dumps(payload, separators=(",", ":")),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                env=environment,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise NexaCompatError("The NexaCompat policy engine timed out.") from error
        except OSError as error:
            raise NexaCompatError(f"Could not run the NexaCompat policy engine: {error}") from error

        stdout = result.stdout if isinstance(result.stdout, str) else ""
        if len(stdout.encode("utf-8", errors="replace")) > MAX_RESPONSE_BYTES:
            raise NexaCompatError("The NexaCompat policy response exceeded its size limit.")
        if result.returncode != 0:
            raise NexaCompatError("The NexaCompat policy engine rejected the planning request.")
        try:
            response = json.loads(stdout)
        except json.JSONDecodeError as error:
            raise NexaCompatError("The NexaCompat policy engine returned invalid JSON.") from error
        if not isinstance(response, dict) or response.get("protocol_version") != 1:
            raise NexaCompatError("The NexaCompat policy response has an unsupported protocol version.")
        raw_plan = response.get("plan")
        if not isinstance(raw_plan, dict):
            raise NexaCompatError("The NexaCompat policy response is missing its plan.")
        status = raw_plan.get("status")
        backend = raw_plan.get("backend")
        graphics = raw_plan.get("graphics")
        launch_permitted = raw_plan.get("launch_permitted")
        if (
            not isinstance(status, str)
            or backend is not None and not isinstance(backend, str)
            or graphics is not None and not isinstance(graphics, str)
            or not isinstance(launch_permitted, bool)
        ):
            raise NexaCompatError("The NexaCompat policy response contains invalid plan fields.")
        return CompatibilityPlan(status, backend, graphics, launch_permitted)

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

        helper = self._resolve_helper()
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
    ) -> CompatibilityPlan:
        """Plan any Windows executable through the common direct-execution policy.

        Steam-managed URI launch and third-party library launchers are excluded
        because neither can directly execute an arbitrary selected EXE/MSI.
        Wine is preferred when it satisfies the graphics requirement; verified
        UMU is the fallback when its Proton graphics stack can satisfy it.
        UMU uses the selected NexaOS prefix via its documented WINEPREFIX
        interface and initializes Proton before the first workload launch.
        """
        inventory = self.detect_runtime_inventory(
            home, system_path, runtime_components, runtime_manager
        )
        direct_backends = [
            backend for backend in inventory
            if backend["kind"] in {"wine", "umu_proton"}
        ]
        eac_profile = None
        if anti_cheat == "easy_anti_cheat_linux_v2":
            if eac_linux_v2_host is None:
                try:
                    from nexaos_anticheat_readiness import (
                        collect_eac_linux_v2_host_readiness,
                    )
                    eac_linux_v2_host = collect_eac_linux_v2_host_readiness()
                except (ImportError, OSError, ValueError) as error:
                    raise NexaCompatError(
                        "The read-only EAC Linux v2 host detector is unavailable; launch is blocked."
                    ) from error
            expected_host_keys = {
                "secure_boot_enabled",
                "recognized_signing_key",
                "kernel_signed_by_recognized_key",
                "loaded_modules_signed_by_recognized_key",
                "tpm2_enabled",
                "measured_boot_present",
                "iommu_enabled",
                "iommu_passthrough_disabled",
                "kernel_lockdown_integrity",
                "kexec_disabled",
                "bpf_lsm_active",
                "systemd_available",
                "vendor_service_installed",
            }
            if (
                not isinstance(eac_linux_v2_host, dict)
                or set(eac_linux_v2_host) != expected_host_keys
                or any(value not in {"pass", "fail", "unknown"} for value in eac_linux_v2_host.values())
            ):
                raise NexaCompatError(
                    "The EAC Linux v2 host-readiness report has an invalid schema; launch is blocked."
                )
            # Community catalogue statuses and manually entered URLs are not
            # publisher authorization. Until a verified vendor profile store
            # supplies evidence, the only safe default is Unknown.
            selected_publisher = publisher_evidence or {"unknown": None}
            if (
                not isinstance(selected_publisher, dict)
                or len(selected_publisher) != 1
                or next(iter(selected_publisher)) not in {"unknown", "not_enabled", "confirmed"}
            ):
                raise NexaCompatError(
                    "The EAC Linux v2 publisher-evidence profile is invalid; launch is blocked."
                )
            eac_profile = {
                "host": eac_linux_v2_host,
                "publisher": selected_publisher,
            }
        return self._run_plan(
            "windows_application",
            graphics,
            anti_cheat,
            direct_backends,
            eac_linux_v2=eac_profile,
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
