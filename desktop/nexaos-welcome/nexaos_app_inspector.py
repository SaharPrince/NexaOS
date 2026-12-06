#!/usr/bin/env python3
"""Read-only PE metadata hints for NexaCompat workload planning.

The inspector never executes the Windows file. Its graphics classification
uses ordinary and delay-load PE import tables; APIs loaded dynamically at
runtime still require runtime testing and may not appear in the result.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

DEFAULT_HELPER = Path("/usr/lib/nexaos/nexa-inspect")
SYSTEM_PATH = "/usr/bin:/usr/sbin:/bin:/sbin"
MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024
MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_IMPORT_LIBRARIES = 4096
MAX_LIBRARY_NAME_LENGTH = 260


class PeInspectionError(RuntimeError):
    """The selected Windows executable could not be safely inspected."""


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
    detection_basis: str = "static_pe_imports"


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
    def _graphics_requirement(imported_libraries: tuple[str, ...]) -> str:
        imported = {name.casefold() for name in imported_libraries}
        if imported.intersection({
            "d3d12.dll",
            "d3d12core.dll",
            "d3d12sdklayers.dll",
        }):
            return "direct3d12"
        if imported.intersection({
            "d3d9.dll",
            "d3d10.dll",
            "d3d10_1.dll",
            "d3d11.dll",
            "dxgi.dll",
        }):
            return "direct3d9_to11"
        return "none"

    @classmethod
    def _parse_report(cls, output: str) -> WindowsExecutableHints:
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

        return WindowsExecutableHints(
            architecture=architecture,
            graphics_requirement=cls._graphics_requirement(imported_libraries),
            imported_libraries=imported_libraries,
            delay_imported_libraries=delay_libraries,
            managed_runtime=managed_runtime,
            clr_header_version=clr_header_version,
            clr_metadata_version=clr_metadata_version,
            clr_flags=clr_flags,
            detection_basis=(
                "static_and_delay_load_pe_imports"
                if delay_libraries
                else "static_pe_imports"
            ),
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
        return self._parse_report(stdout)


__all__ = [
    "NexaAppInspector",
    "PeInspectionError",
    "WindowsExecutableHints",
]
