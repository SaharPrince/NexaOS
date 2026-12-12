#!/usr/bin/env python3
"""Read-only PE metadata hints for NexaCompat workload planning.

The inspector never executes the Windows file. Its graphics classification
uses ordinary and delay-load PE import tables; APIs loaded dynamically at
runtime still require runtime testing and may not appear in the result.
"""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

DEFAULT_HELPER = Path("/usr/lib/nexaos/nexa-inspect")
SYSTEM_PATH = "/usr/bin:/usr/sbin:/bin:/sbin"
MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024
MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_IMPORT_LIBRARIES = 4096
MAX_LIBRARY_NAME_LENGTH = 260
MAX_IMPORT_SYMBOLS = 65536
MAX_IMPORT_SYMBOL_LENGTH = 512
MAX_RUNTIME_CONFIG_BYTES = 1024 * 1024
MAX_APP_CONFIG_BYTES = 256 * 1024
MAX_DEPS_BYTES = 4 * 1024 * 1024
MAX_RUNTIME_FRAMEWORKS = 16
MAX_DEPS_LIBRARIES = 4096
MAX_DEPS_ASSETS = 16384
_NETFX_SKU_RE = re.compile(
    r"\.NETFramework,Version=v(?P<version>\d+\.\d+(?:\.\d+){0,2})"
    r"(?:,Profile=(?P<profile>[A-Za-z][A-Za-z0-9._-]{0,31}))?\Z",
    re.IGNORECASE,
)
_CLR_VERSION_RE = re.compile(r"v\d+\.\d+(?:\.\d+){0,2}\Z", re.IGNORECASE)
_DEPS_TARGET_RE = re.compile(
    r"[A-Za-z0-9._,=+-]{1,256}(?:/[A-Za-z0-9._-]{1,64})?\Z"
)
_TFM_RE = re.compile(
    r"net(?:coreapp|standard)?\d+(?:\.\d+){0,2}(?:-[A-Za-z0-9][A-Za-z0-9.]*)?\Z",
    re.IGNORECASE,
)
_FRAMEWORK_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_FRAMEWORK_VERSION_RE = re.compile(
    r"\d+\.\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?"
    r"(?:\+[0-9A-Za-z][0-9A-Za-z.-]*)?\Z"
)
_ROLL_FORWARD_VALUES = frozenset({
    "Disable",
    "LatestPatch",
    "Minor",
    "LatestMinor",
    "Major",
    "LatestMajor",
})


class PeInspectionError(RuntimeError):
    """The selected Windows executable could not be safely inspected."""


@dataclass(frozen=True)
class RuntimeFrameworkRequirement:
    """One framework dependency declared by a .NET runtime configuration."""

    name: str
    version: str


@dataclass(frozen=True)
class NativeRuntimeRequirement:
    """A conservative native Windows runtime family inferred from PE imports."""

    runtime_id: str
    imported_libraries: tuple[str, ...]
    evidence: str = "static_or_delay_load_pe_import"


@dataclass(frozen=True)
class RuntimeRequirementProfile:
    """Versioned, evidence-only managed-runtime requirements for NexaCompat."""

    schema_version: int
    runtime_family: str
    deployment_model: str
    target_framework: str | None
    frameworks: tuple[RuntimeFrameworkRequirement, ...]
    roll_forward: str | None
    evidence: tuple[str, ...]
    selection_policy: str = "all_required"
    legacy_v2_runtime_activation_policy: bool | None = None


@dataclass(frozen=True)
class DependencyManifestProfile:
    """Bounded, read-only summary of the selected .NET dependency target."""

    schema_version: int
    runtime_target: str
    target_framework: str
    runtime_identifier: str | None
    library_count: int
    managed_asset_count: int
    native_asset_count: int
    managed_assets: tuple[str, ...]
    native_assets: tuple[str, ...]
    evidence: tuple[str, ...] = ("deps_json",)


@dataclass(frozen=True)
class NativeRuntimeAvailability:
    """Prefix-local evidence for the imported DLLs of one native runtime family."""

    runtime_id: str
    imported_libraries: tuple[str, ...]
    available_libraries: tuple[str, ...]
    missing_libraries: tuple[str, ...]
    searched_locations: tuple[str, ...]


@dataclass(frozen=True)
class NativeRuntimeAssessment:
    """Read-only native prerequisite assessment; never installs runtime packages."""

    status: str
    runtimes: tuple[NativeRuntimeAvailability, ...] = ()
    searched_locations: tuple[str, ...] = ()

    @property
    def summary(self) -> str:
        if self.status == "not_detected":
            return "No supported native Windows prerequisite imports were detected."
        if self.status == "prefix_unavailable":
            return "The selected Wine prefix could not be inspected safely."
        missing = sum(len(item.missing_libraries) for item in self.runtimes)
        if missing:
            return f"{missing} imported Windows prerequisite DLL(s) were not found in the application directory or selected prefix."
        return "All detected prerequisite imports were found in the application directory or selected prefix; execution compatibility is not guaranteed."


@dataclass(frozen=True)
class ManagedFrameworkAvailability:
    """Observed framework versions in the selected Wine prefix."""

    name: str
    required_version: str
    available_versions: tuple[str, ...]
    exact_version_available: bool


@dataclass(frozen=True)
class ManagedRuntimeAssessment:
    """Read-only assessment; never installs or modifies managed runtimes."""

    status: str
    frameworks: tuple[ManagedFrameworkAvailability, ...] = ()
    searched_locations: tuple[str, ...] = ()
    runtime_family: str | None = None
    target_framework: str | None = None
    dependency_target: str | None = None
    dependency_runtime_identifier: str | None = None
    dependency_library_count: int = 0
    dependency_managed_asset_count: int = 0
    dependency_native_asset_count: int = 0

    @property
    def summary(self) -> str:
        descriptions = {
            "not_managed": "No managed runtime requirement was detected.",
            "clr_target_unknown": (
                "CLR metadata was detected, but the target framework is unknown; "
                "the metadata version is not a runtime installation check."
            ),
            "dotnet_framework_target_unknown": (
                "Legacy CLR metadata was detected, but the application configuration "
                "does not declare a precise .NET Framework target."
            ),
            "runtime_config_without_framework": (
                "A .NET runtime configuration was found but declares no shared framework."
            ),
            "self_contained_runtime_files_present": (
                "Self-contained .NET runtime files were found beside the application; "
                "compatibility is not yet proven."
            ),
            "self_contained_payload_unverified": (
                "The app declares self-contained .NET deployment, but its local runtime "
                "files were not verified."
            ),
            "frameworks_exactly_present": (
                "All declared .NET shared frameworks have exact-version directories in this prefix."
            ),
            "other_framework_versions_present": (
                "Other .NET framework versions are present; roll-forward compatibility has not been evaluated."
            ),
            "frameworks_partially_present": (
                "Only some declared .NET shared frameworks were found at their exact versions."
            ),
            "frameworks_not_found": (
                "Declared .NET shared frameworks were not found in the standard prefix locations."
            ),
            "wine_mono_prefix_runtime_present": (
                "Wine Mono runtime files for this application's architecture were found in this prefix. "
                "This does not guarantee compatibility with every .NET Framework API."
            ),
            "wine_mono_prefix_runtime_missing": (
                "The selected prefix is missing the expected Wine Mono runtime files for this application's architecture."
            ),
            "dotnet_runtime_target_unresolved": (
                "A dependency manifest was found, but a runtime configuration or installed runtime could not be verified."
            ),
            "prefix_unavailable": (
                "The selected Wine prefix could not be inspected safely for managed-runtime files."
            ),
        }
        message = descriptions.get(
            self.status,
            "The managed runtime requirement could not be verified.",
        )
        if self.dependency_target is not None:
            rid = (
                f", runtime identifier {self.dependency_runtime_identifier}"
                if self.dependency_runtime_identifier
                else ""
            )
            message += (
                f" Dependency manifest target: {self.dependency_target}{rid}; "
                f"{self.dependency_library_count} libraries, "
                f"{self.dependency_managed_asset_count} managed runtime assets, and "
                f"{self.dependency_native_asset_count} native assets."
            )
        return message


@dataclass(frozen=True)
class ApiFamilyRequirement:
    """API-family hint inferred from imported DLLs, not proof of API execution."""

    family: str
    imported_libraries: tuple[str, ...]
    evidence: str = "static_or_delay_load_pe_import"


@dataclass(frozen=True)
class DynamicImportHints:
    """Imported loader APIs that may hide additional runtime dependencies.

    This records available loading/resolution APIs, not proof that an app calls
    them. Their target DLLs and resolved entry points are unknown until runtime
    observation.
    """

    module_loading_apis: tuple[str, ...] = ()
    procedure_lookup_apis: tuple[str, ...] = ()
    module_lookup_apis: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()

    @property
    def may_load_modules_dynamically(self) -> bool:
        return bool(self.module_loading_apis)

    @property
    def may_resolve_symbols_dynamically(self) -> bool:
        return bool(self.procedure_lookup_apis)

    @property
    def has_dynamic_dependency_indicators(self) -> bool:
        return bool(
            self.module_loading_apis
            or self.procedure_lookup_apis
            or self.module_lookup_apis
        )


@dataclass(frozen=True)
class WindowsExecutableHints:
    """Conservative metadata extracted from a PE file without executing it."""

    architecture: str
    graphics_requirement: str
    imported_libraries: tuple[str, ...]
    delay_imported_libraries: tuple[str, ...] = ()
    managed_runtime: str | None = None
    clr_header_version: str | None = None
    clr_metadata_version: str | None = None
    clr_flags: int | None = None
    runtime_requirements: RuntimeRequirementProfile | None = None
    dependency_manifest: DependencyManifestProfile | None = None
    native_runtime_requirements: tuple[NativeRuntimeRequirement, ...] = ()
    detection_basis: str = "static_pe_imports"
    api_family_requirements: tuple[ApiFamilyRequirement, ...] = ()
    dynamic_import_hints: DynamicImportHints = DynamicImportHints()


class NexaAppInspector:
    """Call the fixed, read-only Rust PE inspector with bounded resources."""

    def __init__(
        self,
        executable: Path | str = DEFAULT_HELPER,
        *,
        process_runner: Callable = subprocess.run,
        timeout_seconds: float = 10.0,
        trusted_helper: Callable[[Path], bool] | None = None,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.executable = Path(executable)
        self._process_runner = process_runner
        self.timeout_seconds = timeout_seconds
        self._trusted_helper = trusted_helper or self._is_trusted_helper

    @staticmethod
    def _is_trusted_helper(path: Path) -> bool:
        try:
            info = path.lstat()
        except OSError:
            return False
        return (
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and not info.st_mode & 0o022
            and os.access(path, os.X_OK)
        )

    def _resolve_helper(self) -> Path:
        if not self._trusted_helper(self.executable):
            raise PeInspectionError(
                "The NexaOS PE inspection helper is missing or has unsafe permissions."
            )
        try:
            resolved = self.executable.resolve(strict=True)
        except OSError as error:
            raise PeInspectionError("The NexaOS PE inspection helper could not be resolved.") from error
        if resolved != self.executable.absolute():
            raise PeInspectionError("The NexaOS PE inspection helper path changed unexpectedly.")
        return resolved

    @staticmethod
    def _native_runtime_requirements(
        imported_libraries: tuple[str, ...],
    ) -> tuple[NativeRuntimeRequirement, ...]:
        """Identify native runtime and legacy DirectX import families conservatively.

        Imports are dependency evidence only. An application may carry app-local
        DLLs, and a detected dependency is not proof that its code path executes.
        Provisioning separately checks the selected prefix and a reviewed verb.
        """
        families = {
            "gdi_plus": {"gdiplus.dll"},
            "msxml3": {"msxml3.dll"},
            "msxml4": {"msxml4.dll"},
            "msxml6": {"msxml6.dll"},
            "xml_lite": {"xmllite.dll"},
            "rich_edit_20": {"riched20.dll"},
            "rich_edit_41": {"msftedit.dll"},
            "line_services": {"msls31.dll"},
            "visual_basic_6": {"msvbvm60.dll"},
            "vc_redist_6": {"mfc42.dll", "msvcp60.dll", "msvcirt.dll"},
            "vc_redist_2003": {"mfc71.dll", "mfc71u.dll", "msvcp71.dll", "msvcr71.dll"},
            "vc_redist_2005": {
                "mfc80.dll", "mfc80u.dll", "msvcp80.dll", "msvcr80.dll",
            },
            "vc_redist_2008": {
                "mfc90.dll", "mfc90u.dll", "msvcp90.dll", "msvcr90.dll",
            },
            "vc_redist_2010": {
                "mfc100.dll", "mfc100u.dll", "msvcp100.dll", "msvcr100.dll",
            },
            "vc_redist_2012": {
                "atl110.dll", "mfc110.dll", "mfc110u.dll",
                "msvcp110.dll", "msvcr110.dll", "vcomp110.dll",
            },
            "vc_redist_2013": {
                "mfc120.dll", "mfc120u.dll", "msvcp120.dll",
                "msvcr120.dll", "vcomp120.dll",
            },
            "vc_redist_v14": {
                "concrt140.dll", "mfc140.dll", "mfc140u.dll",
                "mfcm140.dll", "mfcm140u.dll", "msvcp140.dll",
                "msvcp140_1.dll", "msvcp140_2.dll",
                "msvcp140_atomic_wait.dll", "msvcp140_codecvt_ids.dll",
                "vcomp140.dll", "vcamp140.dll", "vccorlib140.dll",
                "vcruntime140.dll", "vcruntime140_1.dll",
            },
            "directx_d3dx9": {
                f"d3dx9_{version}.dll" for version in range(24, 44)
            },
            "directx_d3dx10": {"d3dx10_43.dll"},
            "directx_d3dx11": {"d3dx11_43.dll"},
            "directx_d3dcompiler_42": {"d3dcompiler_42.dll"},
            "directx_d3dcompiler_43": {"d3dcompiler_43.dll"},
            "directx_d3dcompiler_46": {"d3dcompiler_46.dll"},
            "directx_d3dcompiler_47": {"d3dcompiler_47.dll"},
            "directx_dinput8": {"dinput8.dll"},
            "directx_xinput": {"xinput1_3.dll"},
            "directx_xact": {
                f"xactengine3_{version}.dll" for version in range(8)
            },
            "directx_xaudio29": {"xaudio2_9.dll"},
        }
        imported = {name.casefold() for name in imported_libraries}
        requirements = []
        for runtime_id, known_libraries in families.items():
            matches = tuple(sorted(imported.intersection(known_libraries)))
            if matches:
                requirements.append(NativeRuntimeRequirement(runtime_id, matches))
        return tuple(requirements)

    @staticmethod
    def _api_family_requirements(
        imported_libraries: tuple[str, ...],
    ) -> tuple[ApiFamilyRequirement, ...]:
        """Map known imported DLLs to broad API families conservatively.

        This is dependency classification only. An import does not prove the
        imported function executes, while LoadLibrary/GetProcAddress and other
        runtime-generated dependencies may be absent from the PE tables.
        Unknown DLLs remain visible in imported_libraries but are not guessed.
        """
        library_families = {
            "ntdll.dll": {"ntdll"},
            "kernel32.dll": {"kernel32", "file_system"},
            "kernelbase.dll": {"kernel_base", "file_system"},
            "user32.dll": {"user32"},
            "comctl32.dll": {"common_controls"},
            "comdlg32.dll": {"common_dialogs"},
            "psapi.dll": {"process_status"},
            "setupapi.dll": {"device_setup"},
            "wintrust.dll": {"trust_verification"},
            "iphlpapi.dll": {"ip_helper"},
            "version.dll": {"version_info"},
            "gdi32.dll": {"gdi32"},
            "gdiplus.dll": {"gdi_plus"},
            "shell32.dll": {"shell"},
            "shlwapi.dll": {"shell"},
            "ole32.dll": {"com"},
            "oleaut32.dll": {"com"},
            "combase.dll": {"com"},
            "msxml3.dll": {"xml_services"},
            "msxml4.dll": {"xml_services"},
            "msxml6.dll": {"xml_services"},
            "webview2loader.dll": {"webview2_loader"},
            "d3d8.dll": {"direct3d8"},
            "d3d9.dll": {"direct3d9"},
            "d3d10.dll": {"direct3d10"},
            "d3d10_1.dll": {"direct3d10"},
            "d3d11.dll": {"direct3d11"},
            "d3d12.dll": {"direct3d12"},
            "d3d12core.dll": {"direct3d12"},
            "dxgi.dll": {"dxgi"},
            "ws2_32.dll": {"winsock"},
            "winhttp.dll": {"win_http"},
            "wininet.dll": {"win_inet"},
            "advapi32.dll": {"registry", "services"},
            "bcrypt.dll": {"cng"},
            "ncrypt.dll": {"cng"},
            "crypt32.dll": {"crypto_api", "dpapi"},
            "secur32.dll": {"schannel"},
            "sspicli.dll": {"schannel"},
            "msi.dll": {"installer"},
            "mscoree.dll": {"dot_net"},
            "winmm.dll": {"audio"},
            "dsound.dll": {"audio"},
            "dinput8.dll": {"direct_input"},
            "xinput1_3.dll": {"xinput"},
            "xaudio2_7.dll": {"audio"},
            "xaudio2_8.dll": {"audio"},
            "xaudio2_9.dll": {"audio"},
            "mf.dll": {"media_foundation"},
            "mfplat.dll": {"media_foundation"},
            "mfreadwrite.dll": {"media_foundation"},
            "mfplay.dll": {"media_foundation"},
            "evr.dll": {"media_foundation"},
            "wmvcore.dll": {"media_foundation"},
            "winspool.drv": {"printing"},
            "oleacc.dll": {"accessibility"},
            "uiautomationcore.dll": {"accessibility"},
            "ucrtbase.dll": {"crt"},
        }
        # Dependency prefixes classify known helper DLL families without
        # implying that the host runtime implements every exported API.
        dependency_prefix_families = {
            "d3dx9_": {"directx9_helper"},
            "d3dx10_": {"directx10_helper"},
            "d3dx11_": {"directx11_helper"},
            "d3dcompiler_": {"directx_shader_compiler"},
            "xactengine3_": {"xact"},
        }
        # API-set DLLs are import contracts rather than ordinary implementation
        # modules. Classify only known contract namespaces; do not pretend this
        # table resolves the OS API-set schema or identifies the forwarded host.
        api_set_contract_families = {
            "api-ms-win-core-file-": {"file_system"},
            "api-ms-win-core-io-": {"file_system"},
            "api-ms-win-core-namedpipe-": {"kernel32"},
            "api-ms-win-core-synch-": {"kernel32"},
            "api-ms-win-core-memory-": {"kernel32"},
            "api-ms-win-core-heap-": {"kernel32"},
            "api-ms-win-core-processthreads-": {"kernel32"},
            "api-ms-win-core-libraryloader-": {"kernel32"},
            "api-ms-win-core-errorhandling-": {"kernel32"},
            "api-ms-win-core-sysinfo-": {"kernel32"},
            "api-ms-win-core-string-": {"kernel32"},
            "api-ms-win-core-localization-": {"kernel32"},
            "api-ms-win-core-timezone-": {"kernel32"},
            "api-ms-win-core-debug-": {"kernel32"},
            "api-ms-win-core-fibers-": {"kernel32"},
            "api-ms-win-core-console-": {"kernel32"},
            "api-ms-win-core-registry-": {"registry"},
            "api-ms-win-core-com-": {"com"},
            "api-ms-win-core-winrt-": {"com"},
            "api-ms-win-ntuser-": {"user32"},
            "ext-ms-win-ntuser-": {"user32"},
            "api-ms-win-gdi-": {"gdi32"},
            "ext-ms-win-gdi-": {"gdi32"},
            "api-ms-win-shell-": {"shell"},
            "ext-ms-win-shell-": {"shell"},
            "api-ms-win-winsock-": {"winsock"},
            "ext-ms-win-winsock-": {"winsock"},
            "api-ms-win-http-": {"win_http"},
            "ext-ms-win-http-": {"win_http"},
            "api-ms-win-internet-": {"win_inet"},
            "ext-ms-win-internet-": {"win_inet"},
            "api-ms-win-crt-": {"crt"},
        }
        grouped: dict[str, set[str]] = {}
        for library in imported_libraries:
            normalized = library.casefold()
            families = library_families.get(normalized)
            if families is None:
                families = next((
                    candidate
                    for prefix, candidate in dependency_prefix_families.items()
                    if normalized.startswith(prefix)
                ), None)
            if families is None:
                families = next((
                    candidate
                    for prefix, candidate in api_set_contract_families.items()
                    if normalized.startswith(prefix)
                ), ())
            for family in families:
                grouped.setdefault(family, set()).add(normalized)

        return tuple(
            ApiFamilyRequirement(family, tuple(sorted(libraries)))
            for family, libraries in sorted(grouped.items())
        )

    @staticmethod
    def _dynamic_import_hints(
        static_symbols: dict[str, set[str]],
        delay_symbols: dict[str, set[str]],
    ) -> DynamicImportHints:
        """Identify imported Windows APIs that permit dynamic dependency lookup.

        These imports are not proof that the code path executes. In particular,
        GetProcAddress does not reveal the name or address requested at runtime.
        """
        kernel_loader_apis = {
            "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
            "LoadPackagedLibrary", "GetProcAddress", "GetModuleHandleA",
            "GetModuleHandleW", "GetModuleHandleExA", "GetModuleHandleExW",
        }
        ntdll_loader_apis = {
            "LdrLoadDll", "LdrGetProcedureAddress", "LdrGetDllHandle",
            "LdrGetDllHandleEx",
        }
        categories: dict[str, set[str]] = {
            "module_loading": {
                "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA",
                "LoadLibraryExW", "LoadPackagedLibrary", "LdrLoadDll",
            },
            "procedure_lookup": {
                "GetProcAddress", "LdrGetProcedureAddress",
            },
            "module_lookup": {
                "GetModuleHandleA", "GetModuleHandleW", "GetModuleHandleExA",
                "GetModuleHandleExW", "LdrGetDllHandle", "LdrGetDllHandleEx",
            },
        }
        found: dict[str, set[str]] = {key: set() for key in categories}
        evidence: set[str] = set()

        for source, table in (
            ("static_imports", static_symbols),
            ("delay_load_imports", delay_symbols),
        ):
            for module, symbols in table.items():
                if module in {"kernel32.dll", "kernelbase.dll"}:
                    allowed = kernel_loader_apis
                elif module == "ntdll.dll":
                    allowed = ntdll_loader_apis
                elif (
                    module.startswith("api-ms-win-core-libraryloader-")
                    or module.startswith("ext-ms-win-core-libraryloader-")
                ):
                    allowed = kernel_loader_apis
                else:
                    continue

                for symbol in symbols:
                    canonical = next(
                        (candidate for candidate in allowed
                         if candidate.casefold() == symbol.casefold()),
                        None,
                    )
                    if canonical is None:
                        continue
                    for category, candidates in categories.items():
                        if canonical in candidates:
                            found[category].add(canonical)
                            evidence.add(source)

        order = lambda values: tuple(sorted(values, key=str.casefold))
        return DynamicImportHints(
            module_loading_apis=order(found["module_loading"]),
            procedure_lookup_apis=order(found["procedure_lookup"]),
            module_lookup_apis=order(found["module_lookup"]),
            evidence=tuple(sorted(evidence)),
        )

    @staticmethod
    def _graphics_requirement(imported_libraries: tuple[str, ...]) -> str:
        imported = {name.casefold() for name in imported_libraries}
        if imported.intersection({
            "d3d12.dll",
            "d3d12core.dll",
            "d3d12sdklayers.dll",
        }):
            return "direct3d12"
        if "d3d8.dll" in imported:
            return "direct3d8_to11"
        if imported.intersection({
            "d3d9.dll",
            "d3d10.dll",
            "d3d10_1.dll",
            "d3d11.dll",
            "dxgi.dll",
        }):
            return "direct3d9_to11"
        return "none"

    @staticmethod
    def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON object key")
            result[key] = value
        return result

    @staticmethod
    def _reject_json_constant(_value: str) -> None:
        raise ValueError("non-finite JSON number")

    @staticmethod
    def _parse_framework_requirements(
        raw_frameworks: object,
        label: str,
    ) -> tuple[RuntimeFrameworkRequirement, ...]:
        if (
            not isinstance(raw_frameworks, list)
            or not raw_frameworks
            or len(raw_frameworks) > MAX_RUNTIME_FRAMEWORKS
        ):
            raise PeInspectionError(
                f"The .NET runtime configuration contains an invalid {label} list."
            )

        frameworks: list[RuntimeFrameworkRequirement] = []
        seen_names: set[str] = set()
        for item in raw_frameworks:
            if not isinstance(item, dict):
                raise PeInspectionError(
                    f"The .NET runtime configuration contains a malformed {label} entry."
                )
            name = item.get("name")
            version = item.get("version")
            if (
                not isinstance(name, str)
                or not _FRAMEWORK_NAME_RE.fullmatch(name)
                or not isinstance(version, str)
                or not _FRAMEWORK_VERSION_RE.fullmatch(version)
            ):
                raise PeInspectionError(
                    f"The .NET runtime configuration contains an invalid {label} name or version."
                )
            normalized_name = name.casefold()
            if normalized_name in seen_names:
                raise PeInspectionError(
                    f"The .NET runtime configuration repeats a {label} name."
                )
            seen_names.add(normalized_name)
            frameworks.append(RuntimeFrameworkRequirement(name=name, version=version))

        return tuple(frameworks)

    @classmethod
    def _read_runtime_config(
        cls,
        executable: Path,
    ) -> RuntimeRequirementProfile | None:
        """Read a small sibling runtimeconfig file without following symlinks."""
        runtime_config = executable.with_suffix(".runtimeconfig.json")
        open_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        open_flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(runtime_config, open_flags)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise PeInspectionError(
                "The adjacent .NET runtime configuration cannot be opened safely."
            ) from error

        try:
            with os.fdopen(descriptor, "rb") as source:
                info = os.fstat(source.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_size <= 0
                    or info.st_size > MAX_RUNTIME_CONFIG_BYTES
                ):
                    raise PeInspectionError(
                        "The adjacent .NET runtime configuration is not a regular file "
                        "within the 1 MiB size limit."
                    )
                raw = source.read(MAX_RUNTIME_CONFIG_BYTES + 1)
        except PeInspectionError:
            raise
        except OSError as error:
            raise PeInspectionError(
                "The adjacent .NET runtime configuration could not be read."
            ) from error

        if len(raw) > MAX_RUNTIME_CONFIG_BYTES:
            raise PeInspectionError(
                "The adjacent .NET runtime configuration exceeded the 1 MiB size limit."
            )
        try:
            document = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=cls._reject_duplicate_json_keys,
                parse_constant=cls._reject_json_constant,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            raise PeInspectionError(
                "The adjacent .NET runtime configuration is invalid JSON or contains duplicate keys."
            ) from error

        if not isinstance(document, dict):
            raise PeInspectionError(
                "The adjacent .NET runtime configuration must contain a JSON object."
            )
        runtime_options = document.get("runtimeOptions")
        if not isinstance(runtime_options, dict):
            raise PeInspectionError(
                "The adjacent .NET runtime configuration has no valid runtimeOptions object."
            )

        target_framework = runtime_options.get("tfm")
        if target_framework is not None and (
            not isinstance(target_framework, str)
            or len(target_framework) > 128
            or not _TFM_RE.fullmatch(target_framework)
        ):
            raise PeInspectionError(
                "The .NET runtime configuration contains an invalid target framework moniker."
            )

        has_framework = "framework" in runtime_options
        has_frameworks = "frameworks" in runtime_options
        has_included_frameworks = "includedFrameworks" in runtime_options
        if int(has_framework) + int(has_frameworks) > 1:
            raise PeInspectionError(
                "The .NET runtime configuration declares conflicting framework dependency forms."
            )
        if has_included_frameworks and (has_framework or has_frameworks):
            raise PeInspectionError(
                "The .NET runtime configuration mixes self-contained and framework-dependent declarations."
            )

        if has_framework:
            frameworks = cls._parse_framework_requirements(
                [runtime_options["framework"]],
                "framework",
            )
            deployment_model = "framework_dependent"
        elif has_frameworks:
            frameworks = cls._parse_framework_requirements(
                runtime_options["frameworks"],
                "frameworks",
            )
            deployment_model = "framework_dependent"
        elif has_included_frameworks:
            frameworks = cls._parse_framework_requirements(
                runtime_options["includedFrameworks"],
                "includedFrameworks",
            )
            deployment_model = "self_contained_declared"
        else:
            frameworks = ()
            deployment_model = "unknown"

        roll_forward = runtime_options.get("rollForward")
        if roll_forward is not None and (
            not isinstance(roll_forward, str)
            or roll_forward not in _ROLL_FORWARD_VALUES
        ):
            raise PeInspectionError(
                "The .NET runtime configuration contains an invalid rollForward value."
            )

        return RuntimeRequirementProfile(
            schema_version=1,
            runtime_family="dotnet",
            deployment_model=deployment_model,
            target_framework=target_framework,
            frameworks=frameworks,
            roll_forward=roll_forward,
            evidence=("runtimeconfig_json",),
        )

    @staticmethod
    def _read_bounded_sidecar(
        path: Path,
        maximum_bytes: int,
        label: str,
    ) -> bytes | None:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(path, flags)
        except FileNotFoundError:
            return None
        except OSError as error:
            raise PeInspectionError(
                f"The adjacent {label} cannot be opened safely."
            ) from error

        try:
            with os.fdopen(descriptor, "rb") as source:
                info = os.fstat(source.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_size <= 0
                    or info.st_size > maximum_bytes
                ):
                    raise PeInspectionError(
                        f"The adjacent {label} is not a regular file within its size limit."
                    )
                raw = source.read(maximum_bytes + 1)
        except PeInspectionError:
            raise
        except OSError as error:
            raise PeInspectionError(
                f"The adjacent {label} could not be read."
            ) from error

        if len(raw) > maximum_bytes:
            raise PeInspectionError(f"The adjacent {label} exceeded its size limit.")
        return raw

    @classmethod
    def _read_legacy_app_config(
        cls,
        executable: Path,
    ) -> RuntimeRequirementProfile | None:
        """Extract ordered .NET Framework runtime choices from an app.config sidecar."""
        config_path = Path(f"{executable}.config")
        raw = cls._read_bounded_sidecar(
            config_path,
            MAX_APP_CONFIG_BYTES,
            "legacy application configuration",
        )
        if raw is None:
            return None

        try:
            if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                document_text = raw.decode("utf-16")
            else:
                document_text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise PeInspectionError(
                "The adjacent legacy application configuration is not valid UTF-8 or UTF-16 XML."
            ) from error

        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", document_text, re.IGNORECASE):
            raise PeInspectionError(
                "The adjacent legacy application configuration must not declare XML DTDs or entities."
            )
        try:
            root = ET.fromstring(document_text)
        except ET.ParseError as error:
            raise PeInspectionError(
                "The adjacent legacy application configuration is malformed XML."
            ) from error

        if root.tag != "configuration":
            raise PeInspectionError(
                "The adjacent legacy application configuration has an unexpected root element."
            )

        node_count = 0
        stack: list[tuple[ET.Element, int]] = [(root, 0)]
        while stack:
            current, depth = stack.pop()
            node_count += 1
            if node_count > 512 or depth > 32:
                raise PeInspectionError(
                    "The adjacent legacy application configuration exceeds the XML complexity limit."
                )
            stack.extend((child, depth + 1) for child in list(current))

        startup_nodes = root.findall("./startup")
        if len(startup_nodes) > 1:
            raise PeInspectionError(
                "The adjacent legacy application configuration repeats its startup section."
            )
        if not startup_nodes:
            return None

        startup = startup_nodes[0]
        supported = startup.findall("./supportedRuntime")
        required = startup.findall("./requiredRuntime")
        if len(supported) > MAX_RUNTIME_FRAMEWORKS or len(required) > 1:
            raise PeInspectionError(
                "The adjacent legacy application configuration declares too many runtime choices."
            )
        if supported and required:
            raise PeInspectionError(
                "The adjacent legacy application configuration mixes supportedRuntime and requiredRuntime."
            )
        if not supported and not required:
            return None

        legacy_policy_raw = startup.attrib.get("useLegacyV2RuntimeActivationPolicy")
        legacy_policy: bool | None = None
        if legacy_policy_raw is not None:
            normalized_policy = legacy_policy_raw.casefold()
            if normalized_policy not in {"true", "false"}:
                raise PeInspectionError(
                    "The adjacent legacy application configuration has an invalid useLegacyV2RuntimeActivationPolicy value."
                )
            legacy_policy = normalized_policy == "true"

        choices: list[RuntimeFrameworkRequirement] = []
        target_framework: str | None = None
        runtime_nodes = supported if supported else required
        for item in runtime_nodes:
            clr_version = item.attrib.get("version")
            sku = item.attrib.get("sku")
            if clr_version is not None and not _CLR_VERSION_RE.fullmatch(clr_version):
                raise PeInspectionError(
                    "The adjacent legacy application configuration has an invalid CLR version."
                )
            if sku is not None:
                sku_match = _NETFX_SKU_RE.fullmatch(sku)
                if sku_match is None:
                    raise PeInspectionError(
                        "The adjacent legacy application configuration has an invalid .NET Framework SKU."
                    )
                framework_version = sku_match.group("version")
                if target_framework is None:
                    target_framework = sku
                choices.append(RuntimeFrameworkRequirement(
                    name="Microsoft.NETFramework",
                    version=framework_version,
                ))
            elif clr_version is not None:
                # CLR v4.0 is shared by .NET Framework 4.0 through 4.8.1; do not
                # reinterpret it as one exact .NET Framework release.
                choices.append(RuntimeFrameworkRequirement(
                    name="CLR",
                    version=clr_version[1:],
                ))
            else:
                raise PeInspectionError(
                    "The adjacent legacy application configuration has a runtime choice without a version or SKU."
                )

        if not choices:
            return None
        return RuntimeRequirementProfile(
            schema_version=1,
            runtime_family="dotnet_framework",
            deployment_model="framework_dependent",
            target_framework=target_framework,
            frameworks=tuple(choices),
            roll_forward=None,
            evidence=("app_config_supported_runtime",),
            selection_policy="first_available",
            legacy_v2_runtime_activation_policy=legacy_policy,
        )

    @classmethod
    def _read_dependency_manifest(
        cls,
        executable: Path,
    ) -> DependencyManifestProfile | None:
        """Summarize only the selected dependency target; never load its assets."""
        manifest_path = executable.with_suffix(".deps.json")
        raw = cls._read_bounded_sidecar(
            manifest_path,
            MAX_DEPS_BYTES,
            ".deps.json dependency manifest",
        )
        if raw is None:
            return None
        try:
            document = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=cls._reject_duplicate_json_keys,
                parse_constant=cls._reject_json_constant,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            raise PeInspectionError(
                "The adjacent .deps.json dependency manifest is invalid JSON or contains duplicate keys."
            ) from error
        if not isinstance(document, dict):
            raise PeInspectionError(
                "The adjacent .deps.json dependency manifest must contain a JSON object."
            )

        runtime_target = document.get("runtimeTarget")
        targets = document.get("targets")
        libraries = document.get("libraries")
        if (
            not isinstance(runtime_target, dict)
            or not isinstance(targets, dict)
            or not isinstance(libraries, dict)
            or len(targets) > 64
            or len(libraries) > MAX_DEPS_LIBRARIES
        ):
            raise PeInspectionError(
                "The adjacent .deps.json dependency manifest has an invalid target or library table."
            )
        target_name = runtime_target.get("name")
        if (
            not isinstance(target_name, str)
            or not _DEPS_TARGET_RE.fullmatch(target_name)
            or target_name not in targets
        ):
            raise PeInspectionError(
                "The adjacent .deps.json dependency manifest does not identify a valid selected target."
            )

        selected_target = targets[target_name]
        if (
            not isinstance(selected_target, dict)
            or len(selected_target) > MAX_DEPS_LIBRARIES
        ):
            raise PeInspectionError(
                "The selected .deps.json target contains an invalid library table."
            )
        for library_name, metadata in libraries.items():
            if (
                not isinstance(library_name, str)
                or not library_name
                or len(library_name) > 256
                or "\x00" in library_name
                or not isinstance(metadata, dict)
            ):
                raise PeInspectionError(
                    "The .deps.json library metadata contains an invalid entry."
                )

        managed_assets: set[str] = set()
        native_assets: set[str] = set()
        asset_total = 0

        def validate_asset_path(asset_path: object) -> str:
            if (
                not isinstance(asset_path, str)
                or not asset_path
                or len(asset_path) > 512
                or "\x00" in asset_path
            ):
                raise PeInspectionError(
                    "The .deps.json dependency manifest contains an invalid asset path."
                )
            normalized = asset_path.replace("\\", "/")
            parts = normalized.split("/")
            if (
                normalized.startswith("/")
                or ":" in normalized
                or any(part in {"", ".", ".."} for part in parts)
            ):
                raise PeInspectionError(
                    "The .deps.json dependency manifest contains an unsafe asset path."
                )
            return normalized

        for library_name, library_data in selected_target.items():
            if (
                not isinstance(library_name, str)
                or not library_name
                or len(library_name) > 256
                or "\x00" in library_name
                or not isinstance(library_data, dict)
            ):
                raise PeInspectionError(
                    "The selected .deps.json target contains malformed library metadata."
                )

            for section_name, destination in (
                ("runtime", managed_assets),
                ("native", native_assets),
            ):
                section = library_data.get(section_name, {})
                if not isinstance(section, dict):
                    raise PeInspectionError(
                        f"The selected .deps.json target has a malformed {section_name} asset table."
                    )
                for asset_path, asset_metadata in section.items():
                    asset_total += 1
                    if asset_total > MAX_DEPS_ASSETS or not isinstance(asset_metadata, dict):
                        raise PeInspectionError(
                            "The selected .deps.json target exceeds its asset limit or has malformed asset metadata."
                        )
                    destination.add(validate_asset_path(asset_path))

            runtime_targets = library_data.get("runtimeTargets", {})
            if not isinstance(runtime_targets, dict):
                raise PeInspectionError(
                    "The selected .deps.json target has a malformed runtimeTargets table."
                )
            for asset_path, asset_metadata in runtime_targets.items():
                asset_total += 1
                if asset_total > MAX_DEPS_ASSETS or not isinstance(asset_metadata, dict):
                    raise PeInspectionError(
                        "The selected .deps.json target exceeds its runtime asset limit."
                    )
                asset_type = asset_metadata.get("assetType")
                if asset_type == "runtime":
                    managed_assets.add(validate_asset_path(asset_path))
                elif asset_type == "native":
                    native_assets.add(validate_asset_path(asset_path))
                elif asset_type not in {"resources", "compile", "build", "buildMultitargeting", "analyzers"}:
                    raise PeInspectionError(
                        "The selected .deps.json target contains an unknown runtime asset type."
                    )

        target_framework = target_name.split("/", 1)[0]
        runtime_identifier = (
            target_name.split("/", 1)[1]
            if "/" in target_name
            else None
        )
        return DependencyManifestProfile(
            schema_version=1,
            runtime_target=target_name,
            target_framework=target_framework,
            runtime_identifier=runtime_identifier,
            library_count=len(selected_target),
            managed_asset_count=len(managed_assets),
            native_asset_count=len(native_assets),
            managed_assets=tuple(sorted(managed_assets)[:128]),
            native_assets=tuple(sorted(native_assets)[:128]),
        )

    @classmethod
    def _parse_report(
        cls,
        output: str,
        *,
        runtime_config: RuntimeRequirementProfile | None = None,
        app_config: RuntimeRequirementProfile | None = None,
        dependency_manifest: DependencyManifestProfile | None = None,
    ) -> WindowsExecutableHints:
        try:
            report = json.loads(output)
        except json.JSONDecodeError as error:
            raise PeInspectionError("The PE inspection helper returned invalid JSON.") from error
        if not isinstance(report, dict):
            raise PeInspectionError("The PE inspection helper returned an invalid report.")
        if report.get("execution") != "NOT_ATTEMPTED":
            raise PeInspectionError(
                "The PE inspector did not report NOT_ATTEMPTED; execution cannot be assumed absent."
            )

        machine = report.get("machine")
        machine_raw = report.get("machine_raw")
        if type(machine_raw) is not int:
            raise PeInspectionError("The PE inspector returned invalid architecture metadata.")
        if machine == "x86" and machine_raw == 0x014C:
            architecture = "x86"
        elif machine == "AMD64" and machine_raw == 0x8664:
            architecture = "x64"
        else:
            raise PeInspectionError(
                "This Windows executable uses an architecture that NexaOS cannot currently run."
            )

        def parse_library_names(raw_libraries: object, table_label: str) -> tuple[str, ...]:
            if (
                not isinstance(raw_libraries, list)
                or len(raw_libraries) > MAX_IMPORT_LIBRARIES
            ):
                raise PeInspectionError(f"The PE inspector returned an invalid {table_label} table.")
            names: list[str] = []
            for item in raw_libraries:
                if not isinstance(item, dict):
                    raise PeInspectionError(
                        f"The PE inspector returned malformed {table_label} metadata."
                    )
                name = item.get("name")
                if (
                    not isinstance(name, str)
                    or not name
                    or len(name) > MAX_LIBRARY_NAME_LENGTH
                    or "\x00" in name
                ):
                    invalid_name_label = (
                        "imported library name"
                        if table_label == "import"
                        else f"{table_label} library name"
                    )
                    raise PeInspectionError(
                        f"The PE inspector returned an invalid {invalid_name_label}."
                    )
                normalized = name.replace("/", "\\").rsplit("\\", 1)[-1].strip()
                if normalized:
                    names.append(normalized)
            return tuple(sorted(set(names), key=str.casefold))

        raw_imports = report.get("imports")
        normal_libraries = parse_library_names(raw_imports, "import")
        raw_delay_imports = report.get("delay_imports", [])
        delay_libraries = parse_library_names(raw_delay_imports, "delay import")
        imported_libraries = tuple(
            sorted(set(normal_libraries).union(delay_libraries), key=str.casefold)
        )

        def parse_import_symbols(
            raw_libraries: object,
            table_label: str,
        ) -> dict[str, set[str]]:
            if (
                not isinstance(raw_libraries, list)
                or len(raw_libraries) > MAX_IMPORT_LIBRARIES
            ):
                raise PeInspectionError(
                    f"The PE inspector returned an invalid {table_label} symbol table."
                )
            result: dict[str, set[str]] = {}
            symbol_count = 0
            for item in raw_libraries:
                if not isinstance(item, dict):
                    raise PeInspectionError(
                        f"The PE inspector returned malformed {table_label} symbol metadata."
                    )
                name = item.get("name")
                symbols = item.get("symbols", [])
                if (
                    not isinstance(name, str)
                    or not name
                    or len(name) > MAX_LIBRARY_NAME_LENGTH
                    or not isinstance(symbols, list)
                    or len(symbols) > MAX_IMPORT_SYMBOLS
                ):
                    raise PeInspectionError(
                        f"The PE inspector returned an invalid {table_label} symbol entry."
                    )
                symbol_count += len(symbols)
                if symbol_count > MAX_IMPORT_SYMBOLS:
                    raise PeInspectionError(
                        f"The PE inspector returned too many {table_label} symbols."
                    )
                module = name.replace("/", "\\").rsplit("\\", 1)[-1].strip().casefold()
                if not module:
                    raise PeInspectionError(
                        f"The PE inspector returned an invalid {table_label} module name."
                    )
                for symbol in symbols:
                    if (
                        not isinstance(symbol, str)
                        or not symbol
                        or len(symbol) > MAX_IMPORT_SYMBOL_LENGTH
                        or "\x00" in symbol
                    ):
                        raise PeInspectionError(
                            f"The PE inspector returned an invalid {table_label} symbol."
                        )
                    result.setdefault(module, set()).add(symbol)
            return result

        static_symbol_map = parse_import_symbols(raw_imports, "import")
        delay_symbol_map = parse_import_symbols(raw_delay_imports, "delay import")
        dynamic_import_hints = cls._dynamic_import_hints(
            static_symbol_map, delay_symbol_map
        )

        managed_runtime: str | None = None
        clr_header_version: str | None = None
        clr_metadata_version: str | None = None
        clr_flags: int | None = None
        raw_clr = report.get("clr_runtime")
        if raw_clr is not None:
            if not isinstance(raw_clr, dict):
                raise PeInspectionError("The PE inspector returned malformed CLR runtime metadata.")

            def unsigned_integer(value: object, maximum: int, label: str) -> int:
                if type(value) is not int or not 0 <= value <= maximum:
                    raise PeInspectionError(
                        f"The PE inspector returned an invalid CLR {label}."
                    )
                return value

            header_size = unsigned_integer(raw_clr.get("header_size"), 0xFFFFFFFF, "header size")
            major = unsigned_integer(
                raw_clr.get("major_runtime_version"), 0xFFFF, "major version"
            )
            minor = unsigned_integer(
                raw_clr.get("minor_runtime_version"), 0xFFFF, "minor version"
            )
            metadata_size = unsigned_integer(
                raw_clr.get("metadata_size"), 0xFFFFFFFF, "metadata size"
            )
            stream_count = unsigned_integer(
                raw_clr.get("metadata_stream_count"), 64, "metadata stream count"
            )
            clr_flags = unsigned_integer(raw_clr.get("flags"), 0xFFFFFFFF, "flags")
            unsigned_integer(raw_clr.get("header_rva"), 0xFFFFFFFF, "header RVA")
            unsigned_integer(raw_clr.get("metadata_rva"), 0xFFFFFFFF, "metadata RVA")
            unsigned_integer(
                raw_clr.get("entry_point_token_or_rva"),
                0xFFFFFFFF,
                "entry point token or RVA",
            )
            metadata_version = raw_clr.get("metadata_version")
            if (
                header_size < 72
                or metadata_size < 20
                or not 1 <= stream_count <= 64
                or not isinstance(metadata_version, str)
                or not metadata_version
                or len(metadata_version) > 256
                or "\x00" in metadata_version
                or not metadata_version.isascii()
            ):
                raise PeInspectionError("The PE inspector returned invalid CLR runtime metadata.")

            expected_flag_fields = {
                "il_only": bool(clr_flags & 0x00000001),
                "requires_32bit": bool(clr_flags & 0x00000002),
                "strong_name_signed": bool(clr_flags & 0x00000008),
                "native_entry_point": bool(clr_flags & 0x00000010),
                "prefers_32bit": bool(clr_flags & 0x00020000),
            }
            for key, expected in expected_flag_fields.items():
                if type(raw_clr.get(key)) is not bool or raw_clr[key] is not expected:
                    raise PeInspectionError(
                        f"The PE inspector returned inconsistent CLR {key} metadata."
                    )

            managed_runtime = "clr"
            clr_header_version = f"{major}.{minor}"
            clr_metadata_version = metadata_version

        runtime_requirements: RuntimeRequirementProfile | None = None
        selected_profile = runtime_config or app_config
        if selected_profile is not None:
            evidence = list(selected_profile.evidence)
            if raw_clr is not None:
                evidence.insert(0, "pe_clr_descriptor")
            if runtime_config is not None and app_config is not None:
                evidence.append("app_config_present")
            if dependency_manifest is not None:
                evidence.append("deps_json")
            runtime_requirements = RuntimeRequirementProfile(
                schema_version=selected_profile.schema_version,
                runtime_family=selected_profile.runtime_family,
                deployment_model=selected_profile.deployment_model,
                target_framework=selected_profile.target_framework,
                frameworks=selected_profile.frameworks,
                roll_forward=selected_profile.roll_forward,
                evidence=tuple(dict.fromkeys(evidence)),
                selection_policy=selected_profile.selection_policy,
                legacy_v2_runtime_activation_policy=(
                    selected_profile.legacy_v2_runtime_activation_policy
                ),
            )
            managed_runtime = selected_profile.runtime_family
        elif dependency_manifest is not None:
            target = dependency_manifest.target_framework
            runtime_family = (
                "dotnet_framework"
                if target.casefold().startswith(".netframework,")
                else "dotnet"
            )
            evidence = list(dependency_manifest.evidence)
            if raw_clr is not None:
                evidence.insert(0, "pe_clr_descriptor")
            runtime_requirements = RuntimeRequirementProfile(
                schema_version=1,
                runtime_family=runtime_family,
                deployment_model="unknown",
                target_framework=target,
                frameworks=(),
                roll_forward=None,
                evidence=tuple(evidence),
            )
            managed_runtime = runtime_family
        elif raw_clr is not None:
            runtime_requirements = RuntimeRequirementProfile(
                schema_version=1,
                runtime_family="clr",
                deployment_model="unknown",
                target_framework=None,
                frameworks=(),
                roll_forward=None,
                evidence=("pe_clr_descriptor",),
            )
            managed_runtime = "clr"

        return WindowsExecutableHints(
            architecture=architecture,
            graphics_requirement=cls._graphics_requirement(imported_libraries),
            imported_libraries=imported_libraries,
            delay_imported_libraries=delay_libraries,
            managed_runtime=managed_runtime,
            clr_header_version=clr_header_version,
            clr_metadata_version=clr_metadata_version,
            clr_flags=clr_flags,
            runtime_requirements=runtime_requirements,
            dependency_manifest=dependency_manifest,
            native_runtime_requirements=cls._native_runtime_requirements(imported_libraries),
            api_family_requirements=cls._api_family_requirements(imported_libraries),
            dynamic_import_hints=dynamic_import_hints,
            detection_basis=(
                "static_and_delay_load_pe_imports"
                if delay_libraries
                else "static_pe_imports"
            ),
        )

    @staticmethod
    def _trusted_prefix_directory(path: Path, uid: int) -> bool:
        try:
            info = path.lstat()
        except OSError:
            return False
        return (
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == uid
            and not info.st_mode & 0o022
        )

    @staticmethod
    def _trusted_runtime_file(path: Path, uid: int) -> bool:
        try:
            info = path.lstat()
        except OSError:
            return False
        return (
            stat.S_ISREG(info.st_mode)
            and info.st_uid == uid
            and not info.st_mode & 0o022
            and info.st_size > 0
        )

    @classmethod
    def _trusted_runtime_library(
        cls,
        directory: Path,
        library_name: str,
        uid: int,
    ) -> bool:
        """Resolve a Windows DLL name case-insensitively with a bounded scan."""
        try:
            for index, entry in enumerate(directory.iterdir()):
                if index >= 4096:
                    return False
                if entry.name.casefold() == library_name.casefold():
                    return cls._trusted_runtime_file(entry, uid)
        except OSError:
            return False
        return False

    @classmethod
    def _safe_child_directory(
        cls,
        prefix_root: Path,
        relative: Path,
        uid: int,
    ) -> Path | None:
        current = prefix_root
        for part in relative.parts:
            current = current / part
            if not cls._trusted_prefix_directory(current, uid):
                return None
        return current

    @classmethod
    def _framework_has_runtime_payload(
        cls,
        directory: Path,
        framework_name: str,
        uid: int,
    ) -> bool:
        sentinels = {
            "microsoft.netcore.app": ("System.Private.CoreLib.dll",),
            "microsoft.aspnetcore.app": ("Microsoft.AspNetCore.dll",),
            "microsoft.windowsdesktop.app": ("PresentationFramework.dll",),
        }.get(framework_name.casefold())
        if sentinels is not None:
            return any(
                cls._trusted_runtime_file(directory / name, uid)
                for name in sentinels
            )

        try:
            entries = directory.iterdir()
            for index, entry in enumerate(entries):
                if index >= 256:
                    break
                if entry.suffix.casefold() == ".dll" and cls._trusted_runtime_file(entry, uid):
                    return True
        except OSError:
            return False
        return False

    def assess_native_runtime_requirements(
        self,
        executable: Path | str,
        prefix_path: Path | str,
        hints: WindowsExecutableHints,
        prefix_architecture: str,
    ) -> NativeRuntimeAssessment:
        """Locate imported prerequisite DLLs in app-local and architecture-correct prefix paths.

        This is evidence-only: missing imports are reported, never downloaded or
        installed here. Runtime installers require a reviewed mapping, installed
        verb-catalogue verification, and explicit user consent.
        """
        requirements = hints.native_runtime_requirements
        if not requirements:
            return NativeRuntimeAssessment("not_detected")

        owner = os.getuid()
        prefix = Path(prefix_path).absolute()
        application_directory = Path(executable).absolute().parent
        try:
            resolved_prefix = prefix.resolve(strict=True)
            resolved_application = application_directory.resolve(strict=True)
        except OSError:
            return NativeRuntimeAssessment("prefix_unavailable")
        if (
            resolved_prefix != prefix
            or not self._trusted_prefix_directory(prefix, owner)
            or resolved_application != application_directory
            or not self._trusted_prefix_directory(application_directory, owner)
        ):
            return NativeRuntimeAssessment("prefix_unavailable")
        if prefix_architecture not in {"win32", "win64"}:
            return NativeRuntimeAssessment("prefix_unavailable")
        if hints.architecture == "x64" and prefix_architecture != "win64":
            return NativeRuntimeAssessment("prefix_unavailable")

        system_directory = (
            "syswow64"
            if prefix_architecture == "win64" and hints.architecture == "x86"
            else "system32"
        )
        system_relative = Path("drive_c") / "windows" / system_directory
        system_root = self._safe_child_directory(prefix, system_relative, owner)
        searched = [str(application_directory), str(prefix / system_relative)]
        assessments: list[NativeRuntimeAvailability] = []
        for requirement in requirements:
            available: list[str] = []
            missing: list[str] = []
            for library in requirement.imported_libraries:
                app_local = self._trusted_runtime_library(application_directory, library, owner)
                prefix_local = (
                    system_root is not None
                    and self._trusted_runtime_library(system_root, library, owner)
                )
                if app_local or prefix_local:
                    available.append(library)
                else:
                    missing.append(library)
            assessments.append(NativeRuntimeAvailability(
                runtime_id=requirement.runtime_id,
                imported_libraries=requirement.imported_libraries,
                available_libraries=tuple(available),
                missing_libraries=tuple(missing),
                searched_locations=tuple(searched),
            ))

        status = (
            "missing_imports"
            if any(item.missing_libraries for item in assessments)
            else "imports_present"
        )
        return NativeRuntimeAssessment(
            status=status,
            runtimes=tuple(assessments),
            searched_locations=tuple(searched),
        )

    def assess_runtime_requirements(
        self,
        executable: Path | str,
        prefix_path: Path | str,
        hints: WindowsExecutableHints,
        prefix_architecture: str,
    ) -> ManagedRuntimeAssessment:
        """Compare declared .NET requirements with bounded, prefix-local evidence."""
        profile = hints.runtime_requirements
        manifest = hints.dependency_manifest

        def assessed(
            status: str,
            *,
            frameworks: tuple[ManagedFrameworkAvailability, ...] = (),
            searched: tuple[str, ...] = (),
            runtime_family: str | None = None,
            target_framework: str | None = None,
        ) -> ManagedRuntimeAssessment:
            return ManagedRuntimeAssessment(
                status=status,
                frameworks=frameworks,
                searched_locations=searched,
                runtime_family=runtime_family or (profile.runtime_family if profile else None),
                target_framework=(
                    target_framework
                    if target_framework is not None
                    else profile.target_framework if profile else None
                ),
                dependency_target=manifest.target_framework if manifest else None,
                dependency_runtime_identifier=manifest.runtime_identifier if manifest else None,
                dependency_library_count=manifest.library_count if manifest else 0,
                dependency_managed_asset_count=manifest.managed_asset_count if manifest else 0,
                dependency_native_asset_count=manifest.native_asset_count if manifest else 0,
            )

        if profile is None:
            return assessed("not_managed")
        if profile.runtime_family == "dotnet_framework":
            if profile.deployment_model != "framework_dependent" or not profile.frameworks:
                return assessed("dotnet_framework_target_unknown")

            owner = os.getuid()
            prefix = Path(prefix_path).absolute()
            try:
                resolved = prefix.resolve(strict=True)
            except OSError:
                return assessed("prefix_unavailable")
            if resolved != prefix or not self._trusted_prefix_directory(prefix, owner):
                return assessed("prefix_unavailable")

            if prefix_architecture not in {"win32", "win64"}:
                return assessed("prefix_unavailable")
            if hints.architecture == "x64" and prefix_architecture != "win64":
                return assessed("prefix_unavailable")

            mono_relative = Path("drive_c") / "windows" / "mono" / "mono-2.0" / "bin"
            mono_directory = self._safe_child_directory(prefix, mono_relative, owner)
            searched = (str(prefix / mono_relative),)
            if mono_directory is None:
                return assessed(
                    "wine_mono_prefix_runtime_missing",
                    searched=searched,
                    target_framework=profile.target_framework,
                )

            expected_dlls = (
                ("libmono-2.0-x86_64.dll", "mono-2.0.dll", "libmono-2.0.dll")
                if hints.architecture == "x64"
                else ("libmono-2.0-x86.dll", "mono-2.0.dll", "libmono-2.0.dll")
            )
            present = any(
                self._trusted_runtime_file(mono_directory / filename, owner)
                for filename in expected_dlls
            )
            return assessed(
                "wine_mono_prefix_runtime_present"
                if present
                else "wine_mono_prefix_runtime_missing",
                searched=searched,
                target_framework=profile.target_framework,
            )

        if profile.runtime_family == "clr":
            return assessed("clr_target_unknown")
        if profile.deployment_model == "unknown":
            return assessed("dotnet_runtime_target_unresolved")
        if profile.deployment_model == "self_contained_declared":
            application_directory = Path(executable).parent
            owner = os.getuid()
            required_files = ("hostfxr.dll", "hostpolicy.dll", "coreclr.dll")
            found = all(
                self._trusted_runtime_file(application_directory / name, owner)
                for name in required_files
            )
            return assessed(
                "self_contained_runtime_files_present"
                if found
                else "self_contained_payload_unverified",
                searched=(str(application_directory),),
            )
        if profile.deployment_model != "framework_dependent" or not profile.frameworks:
            return assessed("runtime_config_without_framework")

        owner = os.getuid()
        prefix = Path(prefix_path).absolute()
        try:
            resolved = prefix.resolve(strict=True)
        except OSError:
            return assessed("frameworks_not_found")
        if resolved != prefix or not self._trusted_prefix_directory(prefix, owner):
            return assessed("frameworks_not_found")

        if prefix_architecture not in {"win32", "win64"}:
            return assessed("frameworks_not_found")
        if hints.architecture == "x64" and prefix_architecture != "win64":
            return assessed("frameworks_not_found")

        program_files = (
            "Program Files (x86)"
            if prefix_architecture == "win64" and hints.architecture == "x86"
            else "Program Files"
        )
        shared_relative = Path("drive_c") / program_files / "dotnet" / "shared"
        shared_root = self._safe_child_directory(prefix, shared_relative, owner)
        searched = (str(prefix / shared_relative),)
        if shared_root is None:
            return assessed("frameworks_not_found", searched=searched)

        assessments: list[ManagedFrameworkAvailability] = []
        for framework in profile.frameworks:
            framework_directory = shared_root / framework.name
            if not self._trusted_prefix_directory(framework_directory, owner):
                available_versions: tuple[str, ...] = ()
            else:
                try:
                    candidates = []
                    for index, entry in enumerate(framework_directory.iterdir()):
                        if index >= 64:
                            break
                        if (
                            _FRAMEWORK_VERSION_RE.fullmatch(entry.name)
                            and self._trusted_prefix_directory(entry, owner)
                            and self._framework_has_runtime_payload(
                                entry, framework.name, owner
                            )
                        ):
                            candidates.append(entry)
                    candidates.sort(key=lambda item: item.name)
                except OSError:
                    candidates = []
                available_versions = tuple(item.name for item in candidates)

            assessments.append(ManagedFrameworkAvailability(
                name=framework.name,
                required_version=framework.version,
                available_versions=available_versions,
                exact_version_available=framework.version in available_versions,
            ))

        exact_count = sum(item.exact_version_available for item in assessments)
        available_count = sum(bool(item.available_versions) for item in assessments)
        if exact_count == len(assessments):
            status = "frameworks_exactly_present"
        elif available_count == len(assessments):
            status = "other_framework_versions_present"
        elif available_count:
            status = "frameworks_partially_present"
        else:
            status = "frameworks_not_found"

        return assessed(
            status,
            frameworks=tuple(assessments),
            searched=searched,
        )

    def inspect(self, executable: Path | str) -> WindowsExecutableHints:
        selected = Path(executable)
        if not selected.is_absolute():
            raise PeInspectionError("Choose the Windows executable using an absolute file path.")
        try:
            info = selected.lstat()
        except OSError as error:
            raise PeInspectionError(f"The selected Windows executable is unavailable: {error}") from error
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(info.st_mode)
            or info.st_size <= 0
            or info.st_size > MAX_EXECUTABLE_BYTES
        ):
            raise PeInspectionError(
                "Choose a non-empty regular Windows executable within the PE inspection size limit."
            )

        helper = self._resolve_helper()
        environment = {
            "HOME": str(Path.home()),
            "PATH": SYSTEM_PATH,
            "LANG": "C.UTF-8",
        }
        try:
            result = self._process_runner(
                [str(helper), "inspect", "--json", str(selected)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                close_fds=True,
                env=environment,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise PeInspectionError("The Windows executable metadata inspection timed out.") from error
        except OSError as error:
            raise PeInspectionError(f"Could not start the PE inspection helper: {error}") from error

        stdout = result.stdout if isinstance(result.stdout, str) else ""
        if len(stdout.encode("utf-8", errors="replace")) > MAX_REPORT_BYTES:
            raise PeInspectionError("The PE inspection report exceeded its size limit.")
        if result.returncode != 0:
            detail = (result.stderr or "").strip() if isinstance(result.stderr, str) else ""
            suffix = f" {detail[:400]}" if detail else ""
            raise PeInspectionError(f"The selected file is not a supported PE executable.{suffix}")
        runtime_config = self._read_runtime_config(selected)
        app_config = self._read_legacy_app_config(selected)
        dependency_manifest = self._read_dependency_manifest(selected)
        return self._parse_report(
            stdout,
            runtime_config=runtime_config,
            app_config=app_config,
            dependency_manifest=dependency_manifest,
        )


__all__ = [
    "ManagedFrameworkAvailability",
    "DependencyManifestProfile",
    "ManagedRuntimeAssessment",
    "NexaAppInspector",
    "NativeRuntimeAssessment",
    "NativeRuntimeAvailability",
    "NativeRuntimeRequirement",
    "PeInspectionError",
    "RuntimeFrameworkRequirement",
    "RuntimeRequirementProfile",
    "WindowsExecutableHints",
]
