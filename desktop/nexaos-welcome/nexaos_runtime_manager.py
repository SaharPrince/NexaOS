#!/usr/bin/env python3
"""Provision the fixed NexaOS Windows runtime stack from signed Debian repositories.

This module never accepts package names, URLs, shell fragments, or installer
commands from a caller. Missing components are installed only from the
administrator-configured APT repositories after a polkit authorization prompt.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
from functools import lru_cache
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Callable

APT_GET = Path("/usr/bin/apt-get")
DPKG = Path("/usr/bin/dpkg")
DPKG_QUERY = Path("/usr/bin/dpkg-query")
ENV = Path("/usr/bin/env")
PKEXEC = Path("/usr/bin/pkexec")
RUNTIME_REPAIR_HELPER = Path("/usr/lib/nexaos/nexaos-runtime-repair")
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
SUPPORTED_ARCHITECTURE = "amd64"

WINE_MONO_VERSION = "10.4.1"
WINE_MONO_PATH = Path("/usr/share/wine/mono/wine-mono-10.4.1-x86.msi")
WINE_MONO_SHA256 = "071f4b2887e1c97a11d791ff3d65be9429eed6dec4c2708888bfd546ba358e23"
WINE_MONO_SIZE = 85_504_000

VKD3D_PROTON_VERSION = "3.2"
VKD3D_PROTON_PATH = Path("/usr/share/wine/vkd3d-proton/vkd3d-proton-3.2")
VKD3D_REQUIRED_FILES = (
    "setup_vkd3d_proton.sh",
    "x64/d3d12.dll",
    "x64/d3d12core.dll",
    "x86/d3d12.dll",
    "x86/d3d12core.dll",
)

UMU_PACKAGE_NAME = "python3-umu-launcher"
UMU_PACKAGE_VERSION = "1.4.4-1"
UMU_EXECUTABLE = Path("/usr/bin/umu-run")
DXVK_SETUP_EXECUTABLE = Path("/usr/bin/dxvk-setup")
VULKANINFO_EXECUTABLE = Path("/usr/bin/vulkaninfo")
BUBBLEWRAP_EXECUTABLE = Path("/usr/bin/bwrap")
PROTON_RUNTIME_ROOT = Path("/usr/share/nexaos/compat-runtimes/proton-11.0-3")
MAX_PROTON_MANIFEST_BYTES = 1_048_576
MAX_PROTON_MANIFEST_FILES = 100_000
MAX_PROTON_RUNTIME_BYTES = 20 * 1024 * 1024 * 1024

# This allowlist is deliberately limited to the shared Windows execution stack.
# Debian's signed repository metadata supplies package authenticity and hashes.
REQUIRED_PACKAGES = (
    "wine",
    "wine32:i386",
    "winetricks",
    "cabextract",
    "unzip",
    "curl",
    "zstd",
    "bubblewrap",
    "libgl1:i386",
    "libglx-mesa0:i386",
    "libgl1-mesa-dri:i386",
    "dxvk",
    "dxvk-wine32:i386",
    "dxvk-wine64:amd64",
    "mesa-vulkan-drivers",
    "mesa-vulkan-drivers:i386",
    "libvulkan1",
    "libvulkan1:i386",
)


class RuntimeProvisionError(RuntimeError):
    """The NexaOS Windows runtime could not be verified or provisioned."""


@dataclass(frozen=True)
class RuntimeProvisionReport:
    installed: tuple[str, ...]
    missing: tuple[str, ...]
    changed_system: bool


@dataclass(frozen=True)
class UpstreamRuntimeComponents:
    """Integrity-checked optional compatibility components staged by NexaOS."""

    wine_mono_version: str | None
    vkd3d_proton_version: str | None
    umu_version: str | None

    @property
    def wine_mono_available(self) -> bool:
        return self.wine_mono_version is not None

    @property
    def vkd3d_proton_available(self) -> bool:
        return self.vkd3d_proton_version is not None

    @property
    def umu_available(self) -> bool:
        return self.umu_version is not None


class NexaRuntimeManager:
    """Inspect and repair the fixed amd64 Wine/DXVK runtime dependency set."""

    def __init__(
        self,
        *,
        process_runner: Callable = subprocess.run,
        timeout_seconds: float = 1200.0,
        effective_uid: Callable[[], int] = os.geteuid,
        trusted_program: Callable[[Path], bool] | None = None,
        trusted_artifact: Callable[[Path], bool] | None = None,
        wine_root: Path = Path("/usr/share/wine"),
        umu_executable: Path = UMU_EXECUTABLE,
        proton_runtime_root: Path = PROTON_RUNTIME_ROOT,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self._process_runner = process_runner
        self.timeout_seconds = timeout_seconds
        self._effective_uid = effective_uid
        self._trusted_program = trusted_program or self._is_trusted_system_program
        self._trusted_artifact = trusted_artifact or self._is_trusted_system_artifact
        self.wine_root = Path(wine_root)
        self.umu_executable = Path(umu_executable)
        self.proton_runtime_root = Path(proton_runtime_root)
        self._proton_manifest_cache_key: tuple[object, ...] | None = None
        self._proton_manifest_cache: dict[str, object] | None = None
        self._proton_payload_cache: dict[str, tuple[int, int, int, int, int]] | None = None

    @staticmethod
    def _is_trusted_system_artifact(path: Path) -> bool:
        """Require root-owned, non-writable directories/files with no symlink components."""
        try:
            resolved = path.absolute()
            current = Path(resolved.anchor)
            for part in resolved.parts[1:]:
                current = current / part
                info = current.lstat()
                if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                    return False
                if current != resolved and not stat.S_ISDIR(info.st_mode):
                    return False
            final = resolved.lstat()
            return stat.S_ISDIR(final.st_mode) or stat.S_ISREG(final.st_mode)
        except OSError:
            return False

    @staticmethod
    def _is_trusted_system_program(path: Path) -> bool:
        """Accept only root-owned, non-writable system executables."""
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

    def _require_program(self, path: Path) -> None:
        if not self._trusted_program(path):
            raise RuntimeProvisionError(
                f"A required system package-management command is missing or unsafe: {path}"
            )

    def _run(self, command: list[str], *, timeout: float | None = None):
        if not command or not Path(command[0]).is_absolute():
            raise RuntimeProvisionError("A runtime-management command was not an absolute system path.")
        self._require_program(Path(command[0]))
        try:
            return self._process_runner(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                close_fds=True,
                env={
                    "HOME": "/root" if self._effective_uid() == 0 else str(Path.home()),
                    "PATH": SYSTEM_PATH,
                    "LANG": "C.UTF-8",
                },
                timeout=timeout if timeout is not None else self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise RuntimeProvisionError("The Windows runtime package operation timed out.") from error
        except OSError as error:
            raise RuntimeProvisionError(
                f"Could not start the Windows runtime package operation: {error}"
            ) from error

    def _root_command(self, command: list[str], *, timeout: float | None = None):
        if not command or not Path(command[0]).is_absolute():
            raise RuntimeProvisionError("A privileged package command was not an absolute system path.")
        self._require_program(Path(command[0]))
        if self._effective_uid() == 0:
            return self._run(command, timeout=timeout)
        self._require_program(PKEXEC)
        # env sets a fixed noninteractive frontend; no caller-provided environment
        # variables or command text are forwarded through the privilege boundary.
        self._require_program(ENV)
        return self._run(
            [str(PKEXEC), str(ENV), "DEBIAN_FRONTEND=noninteractive", *command],
            timeout=timeout,
        )

    def _architecture_state(self) -> bool:
        self._require_program(DPKG)
        architecture = self._run([str(DPKG), "--print-architecture"])
        if architecture.returncode != 0:
            raise RuntimeProvisionError("Could not identify the NexaOS system architecture.")
        if architecture.stdout.strip() != SUPPORTED_ARCHITECTURE:
            raise RuntimeProvisionError(
                "The current automatic Windows runtime manifest supports Debian amd64 only."
            )

        foreign = self._run([str(DPKG), "--print-foreign-architectures"])
        if foreign.returncode != 0:
            raise RuntimeProvisionError("Could not inspect configured Debian foreign architectures.")
        return "i386" in {line.strip() for line in foreign.stdout.splitlines()}

    def _installed_packages(self) -> tuple[str, ...]:
        self._require_program(DPKG_QUERY)
        installed: list[str] = []
        for package in REQUIRED_PACKAGES:
            result = self._run(
                [str(DPKG_QUERY), "-W", "-f=${Status}", package],
                timeout=30.0,
            )
            if result.returncode == 0 and result.stdout.strip() == "install ok installed":
                installed.append(package)
        return tuple(installed)

    @staticmethod
    @lru_cache(maxsize=16)
    def _cached_sha256(
        path_text: str,
        device: int,
        inode: int,
        expected_size: int,
        modified_ns: int,
        changed_ns: int,
    ) -> str:
        """Hash only the exact root-owned file identity represented by the cache key."""
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path_text, flags)
        with os.fdopen(fd, "rb") as payload:
            info = os.fstat(payload.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_dev != device
                or info.st_ino != inode
                or info.st_size != expected_size
                or info.st_mtime_ns != modified_ns
                or info.st_ctime_ns != changed_ns
            ):
                raise OSError("Wine Mono payload changed while its integrity was checked")
            digest = hashlib.sha256()
            for chunk in iter(lambda: payload.read(1024 * 1024), b""):
                digest.update(chunk)
            return digest.hexdigest()

    def _wine_mono_is_verified(self) -> bool:
        payload = self.wine_root / "mono" / WINE_MONO_PATH.name
        if not self._trusted_artifact(payload):
            return False
        try:
            info = payload.stat()
        except OSError:
            return False
        if not stat.S_ISREG(info.st_mode) or info.st_size != WINE_MONO_SIZE:
            return False
        try:
            digest = self._cached_sha256(
                str(payload),
                info.st_dev,
                info.st_ino,
                info.st_size,
                info.st_mtime_ns,
                info.st_ctime_ns,
            )
        except OSError:
            return False
        return digest == WINE_MONO_SHA256

    def _vkd3d_proton_is_verified(self) -> bool:
        runtime = self.wine_root / "vkd3d-proton" / f"vkd3d-proton-{VKD3D_PROTON_VERSION}"
        if not self._trusted_artifact(runtime):
            return False
        for relative in VKD3D_REQUIRED_FILES:
            payload = runtime / relative
            if not self._trusted_artifact(payload):
                return False
            try:
                info = payload.stat()
            except OSError:
                return False
            if not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
                return False
            if relative.endswith(".sh") and not os.access(payload, os.X_OK):
                return False
        return True

    def _umu_is_verified(self) -> bool:
        if not self._trusted_artifact(self.umu_executable) or not os.access(
            self.umu_executable, os.X_OK
        ):
            return False
        try:
            package = self._run([
                str(DPKG_QUERY),
                "-W",
                "-f=${Status}\t${Version}\t${Architecture}",
                UMU_PACKAGE_NAME,
            ], timeout=30.0)
        except RuntimeProvisionError:
            return False
        if package.returncode != 0:
            return False
        return package.stdout.strip() == f"install ok installed\t{UMU_PACKAGE_VERSION}\tamd64"

    def verified_vkd3d_proton_payload(self) -> Path | None:
        """Return the pinned VKD3D-Proton tree only when all required files verify."""
        runtime = self.wine_root / "vkd3d-proton" / f"vkd3d-proton-{VKD3D_PROTON_VERSION}"
        return runtime if self._vkd3d_proton_is_verified() else None

    def verified_dxvk_setup_executable(self) -> Path | None:
        """Return the package-managed DXVK setup tool when all core packages exist."""
        required = {
            "dxvk",
            "dxvk-wine32:i386",
            "dxvk-wine64:amd64",
            "libvulkan1",
            "libvulkan1:i386",
        }
        try:
            installed = set(self._installed_packages())
        except RuntimeProvisionError:
            return None
        if not required.issubset(installed):
            return None
        if not self._trusted_program(DXVK_SETUP_EXECUTABLE):
            return None
        return DXVK_SETUP_EXECUTABLE

    def host_supports_vulkan_13(self) -> bool:
        """Require vulkaninfo to report a Vulkan 1.3+ physical device."""
        if not self._trusted_program(VULKANINFO_EXECUTABLE):
            return False
        try:
            result = self._run(
                [str(VULKANINFO_EXECUTABLE), "--summary"],
                timeout=20.0,
            )
        except RuntimeProvisionError:
            return False
        if result.returncode != 0:
            return False
        import re
        versions = re.findall(
            r"apiVersion\s*=\s*(\d+)\.(\d+)\.",
            result.stdout or "",
        )
        return any(
            int(major) > 1 or (int(major) == 1 and int(minor) >= 3)
            for major, minor in versions
        )


    def _installed_package_version(self, package: str) -> str | None:
        """Return a Debian version only for a package in the installed state."""
        if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?::(?:amd64|i386))?", package):
            return None
        if not self._trusted_program(DPKG_QUERY):
            return None
        try:
            result = self._run(
                [str(DPKG_QUERY), "-W", "-f=${Status}\t${Version}", package],
                timeout=20.0,
            )
        except RuntimeProvisionError:
            return None
        if result.returncode != 0 or not isinstance(result.stdout, str):
            return None
        fields = result.stdout.strip().split("\t", 1)
        if len(fields) != 2 or fields[0] != "install ok installed" or not fields[1]:
            return None
        return fields[1]


    def verified_bubblewrap_executable(self) -> Path | None:
        """Return bubblewrap only when the fixed system binary and package are trusted."""
        package_version = self._installed_package_version("bubblewrap")
        executable = BUBBLEWRAP_EXECUTABLE
        if package_version is None or not self._trusted_program(executable):
            return None
        try:
            resolved = executable.resolve(strict=True)
        except OSError:
            return None
        if resolved != executable:
            return None
        return resolved

    def verified_wine_version(self) -> str | None:
        """Return Wine 11 stable or Wine 12 RC only when binary and package agree."""
        package_version = self._installed_package_version("wine")
        if package_version is None:
            return None
        try:
            binary = Path("/usr/bin/wine").resolve(strict=True)
        except OSError:
            return None
        if not self._trusted_program(binary):
            return None
        try:
            result = self._run([str(binary), "--version"], timeout=10.0)
        except RuntimeProvisionError:
            return None
        if result.returncode != 0 or not isinstance(result.stdout, str):
            return None
        match = re.fullmatch(r"wine-(11\.0|12\.0-rc2)", result.stdout.strip())
        if match is None:
            return None
        version = match.group(1)
        if not package_version.startswith(version):
            return None
        return version

    def verified_wine_wow64_available(self) -> bool:
        """Require version-matched x86 and x86-64 Wine packages."""
        version = self.verified_wine_version()
        if version is None:
            return False
        x86 = self._installed_package_version("wine32:i386")
        x64 = self._installed_package_version("wine64:amd64")
        return bool(x86 and x64 and x86.startswith(version) and x64.startswith(version))

    def verified_dxvk_version(self) -> str | None:
        """Return only DXVK 3.2.1 when both guest-architecture packages agree."""
        x86 = self._installed_package_version("dxvk-wine32:i386")
        x64 = self._installed_package_version("dxvk-wine64:amd64")
        if not x86 or not x64 or not re.search(r"(?:^|:)3\.2\.1(?:[-+~.]|$)", x86):
            return None
        if not re.search(r"(?:^|:)3\.2\.1(?:[-+~.]|$)", x64):
            return None
        return "3.2.1"

    def probe_ntsync_accessible(self) -> bool:
        """Open /dev/ntsync read-write without loading modules or changing the host."""
        descriptor = -1
        try:
            descriptor = os.open(
                "/dev/ntsync",
                os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            )
            return stat.S_ISCHR(os.fstat(descriptor).st_mode)
        except OSError:
            return False
        finally:
            if descriptor >= 0:
                os.close(descriptor)

    def _verified_proton_manifest(self) -> dict[str, object] | None:
        """Verify all files in the fixed Proton bundle against a root-owned SHA-256 manifest."""
        root = self.proton_runtime_root
        manifest_path = root / "manifest.json"
        if not self._trusted_artifact(root) or not self._trusted_artifact(manifest_path):
            return None
        descriptor = -1
        manifest_cache_key: tuple[object, ...] | None = None
        try:
            descriptor = os.open(
                manifest_path,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            )
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0
                or info.st_mode & 0o022
                or info.st_size <= 0
                or info.st_size > MAX_PROTON_MANIFEST_BYTES
            ):
                return None
            manifest_cache_key = (
                str(root.absolute()), info.st_dev, info.st_ino, info.st_size,
                info.st_mtime_ns, info.st_ctime_ns,
            )
            if (
                self._proton_manifest_cache is not None
                and self._proton_payload_cache is not None
                and self._proton_manifest_cache_key == manifest_cache_key
            ):
                cache_valid = True
                for relative_text, fingerprint in self._proton_payload_cache.items():
                    cached_path = root.joinpath(*PurePosixPath(relative_text).parts)
                    if not self._trusted_artifact(cached_path):
                        cache_valid = False
                        break
                    try:
                        cached_info = cached_path.lstat()
                    except OSError:
                        cache_valid = False
                        break
                    current = (
                        cached_info.st_dev, cached_info.st_ino, cached_info.st_size,
                        cached_info.st_mtime_ns, cached_info.st_ctime_ns,
                    )
                    if (
                        not stat.S_ISREG(cached_info.st_mode)
                        or cached_info.st_uid != 0
                        or cached_info.st_mode & 0o022
                        or current != fingerprint
                    ):
                        cache_valid = False
                        break
                if cache_valid:
                    return self._proton_manifest_cache
            with os.fdopen(descriptor, "rb") as stream:
                descriptor = -1
                raw = stream.read(MAX_PROTON_MANIFEST_BYTES + 1)
                after = os.fstat(stream.fileno())
            if (
                len(raw) > MAX_PROTON_MANIFEST_BYTES
                or len(raw) != info.st_size
                or (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
            ):
                return None
            manifest = json.loads(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None
        finally:
            if descriptor >= 0:
                os.close(descriptor)

        required_keys = {
            "schema_version",
            "runtime",
            "version",
            "guest_architectures",
            "graphics",
            "files",
        }
        architectures = manifest.get("guest_architectures") if isinstance(manifest, dict) else None
        graphics = manifest.get("graphics") if isinstance(manifest, dict) else None
        if (
            not isinstance(manifest, dict)
            or set(manifest) != required_keys
            or manifest.get("schema_version") != 1
            or manifest.get("runtime") != "proton"
            or manifest.get("version") != "11.0-3"
            or not isinstance(architectures, list)
            or set(architectures) != {"x86", "x86_64"}
            or graphics != {"dxvk": "3.2.1", "vkd3d_proton": "3.2"}
            or not isinstance(manifest.get("files"), list)
            or not 0 < len(manifest["files"]) <= MAX_PROTON_MANIFEST_FILES
        ):
            return None

        total_bytes = 0
        seen: set[str] = set()
        verified_payloads: dict[str, tuple[int, int, int, int, int]] = {}
        for entry in manifest["files"]:
            if (
                not isinstance(entry, dict)
                or set(entry) != {"path", "sha256"}
                or not isinstance(entry["path"], str)
                or not isinstance(entry["sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])
            ):
                return None
            relative = PurePosixPath(entry["path"])
            if (
                relative.is_absolute()
                or not relative.parts
                or any(part in {"", ".", ".."} for part in relative.parts)
                or entry["path"] in seen
            ):
                return None
            seen.add(entry["path"])
            selected = root.joinpath(*relative.parts)
            if not self._trusted_artifact(selected):
                return None
            file_descriptor = -1
            try:
                file_descriptor = os.open(
                    selected,
                    os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                )
                file_info = os.fstat(file_descriptor)
                if (
                    not stat.S_ISREG(file_info.st_mode)
                    or file_info.st_uid != 0
                    or file_info.st_mode & 0o022
                    or file_info.st_size < 0
                ):
                    return None
                total_bytes += file_info.st_size
                if total_bytes > MAX_PROTON_RUNTIME_BYTES:
                    return None
                fingerprint = (
                    file_info.st_dev, file_info.st_ino, file_info.st_size,
                    file_info.st_mtime_ns, file_info.st_ctime_ns,
                )
                digest = hashlib.sha256()
                with os.fdopen(file_descriptor, "rb") as stream:
                    file_descriptor = -1
                    while True:
                        chunk = stream.read(1024 * 1024)
                        if not chunk:
                            break
                        digest.update(chunk)
                    final_info = os.fstat(stream.fileno())
                if (
                    (
                        file_info.st_dev, file_info.st_ino, file_info.st_size,
                        file_info.st_mtime_ns, file_info.st_ctime_ns,
                    )
                    != (
                        final_info.st_dev, final_info.st_ino, final_info.st_size,
                        final_info.st_mtime_ns, final_info.st_ctime_ns,
                    )
                    or digest.hexdigest() != entry["sha256"]
                ):
                    return None
                verified_payloads[entry["path"]] = fingerprint
            except OSError:
                return None
            finally:
                if file_descriptor >= 0:
                    os.close(file_descriptor)
        if manifest_cache_key is not None:
            self._proton_manifest_cache_key = manifest_cache_key
            self._proton_manifest_cache = manifest
            self._proton_payload_cache = verified_payloads
        return manifest

    def verified_proton_runtime(self) -> Path | None:
        """Return Proton 11.0-3 only after every manifest-listed payload hash passes."""
        return (
            self.proton_runtime_root
            if self._verified_proton_manifest() is not None
            else None
        )

    def verified_proton_version(self) -> str | None:
        manifest = self._verified_proton_manifest()
        return manifest.get("version") if manifest is not None else None

    def verified_proton_wow64_available(self) -> bool:
        return self._verified_proton_manifest() is not None

    def verified_proton_graphics_versions(self) -> tuple[str | None, str | None]:
        manifest = self._verified_proton_manifest()
        if manifest is None:
            return None, None
        graphics = manifest["graphics"]
        return graphics["dxvk"], graphics["vkd3d_proton"]

    def host_supports_dxvk(self) -> bool:
        """Require packaged Debian DXVK plus a Vulkan 1.3+ physical device."""
        return (
            self.verified_dxvk_setup_executable() is not None
            and self.host_supports_vulkan_13()
        )

    def host_supports_umu_graphics(self) -> bool:
        """Require the verified UMU launcher and a Vulkan 1.3+ physical device."""
        return self._umu_is_verified() and self.host_supports_vulkan_13()

    def verified_umu_executable(self) -> Path | None:
        """Return UMU only when both its fixed executable and Debian package verify."""
        return self.umu_executable if self._umu_is_verified() else None

    def verified_wine_mono_payload(self) -> Path | None:
        """Return the exact pinned Wine Mono MSI only after full integrity checks."""
        payload = self.wine_root / "mono" / WINE_MONO_PATH.name
        return payload if self._wine_mono_is_verified() else None

    def inspect_upstream_components(self) -> UpstreamRuntimeComponents:
        """Verify the pre-staged Wine Mono, VKD3D-Proton, and UMU components.

        The fetch scripts verify published SHA-256 values and package metadata
        at image-build time. Runtime checks reject incomplete, symlinked,
        non-root-owned, or user-writable staged files. Wine Mono is also
        re-hashed, cached by path/size/mtime to avoid repeatedly reading 85 MB.
        """
        mono_version = WINE_MONO_VERSION if self._wine_mono_is_verified() else None
        vkd3d_version = VKD3D_PROTON_VERSION if self._vkd3d_proton_is_verified() else None
        umu_version = UMU_PACKAGE_VERSION if self._umu_is_verified() else None
        return UpstreamRuntimeComponents(mono_version, vkd3d_version, umu_version)

    def ensure_all_components_ready(self) -> UpstreamRuntimeComponents:
        """Prepare the complete pinned runtime stack, then verify every component.

        Debian packages are repaired first. Missing Wine Mono, VKD3D-Proton, or
        UMU components are then passed as fixed identifiers to one root-owned
        helper. The helper accepts no paths, URLs, package names, or commands.
        """
        self.ensure_ready()
        components = self.inspect_upstream_components()
        missing: list[str] = []
        if not components.wine_mono_available:
            missing.append("wine-mono")
        if not components.vkd3d_proton_available:
            missing.append("vkd3d-proton")
        if not components.umu_available:
            missing.append("umu")
        if not missing:
            return components

        result = self._root_command(
            [str(RUNTIME_REPAIR_HELPER), *missing],
            timeout=self.timeout_seconds,
        )
        if result.returncode != 0:
            raise RuntimeProvisionError(
                "NexaOS could not repair the pinned upstream runtime components. "
                "No Windows program was launched."
            )

        verified = self.inspect_upstream_components()
        still_missing: list[str] = []
        if not verified.wine_mono_available:
            still_missing.append("Wine Mono")
        if not verified.vkd3d_proton_available:
            still_missing.append("VKD3D-Proton")
        if not verified.umu_available:
            still_missing.append("UMU")
        if still_missing:
            raise RuntimeProvisionError(
                "Runtime repair completed without verifying: " + ", ".join(still_missing)
            )
        return verified

    def inspect(self) -> RuntimeProvisionReport:
        """Return verified package state without changing the machine."""
        self._architecture_state()
        installed = self._installed_packages()
        installed_set = set(installed)
        missing = tuple(item for item in REQUIRED_PACKAGES if item not in installed_set)
        return RuntimeProvisionReport(installed, missing, False)

    def ensure_ready(self) -> RuntimeProvisionReport:
        """Install only missing allowlisted packages, then verify every package."""
        has_i386 = self._architecture_state()
        changed = False
        if not has_i386:
            result = self._root_command([str(DPKG), "--add-architecture", "i386"])
            if result.returncode != 0:
                raise RuntimeProvisionError(
                    "Could not enable Debian i386 package support. No Windows program was launched."
                )
            changed = True

        installed = self._installed_packages()
        installed_set = set(installed)
        missing = tuple(item for item in REQUIRED_PACKAGES if item not in installed_set)
        if not missing:
            return RuntimeProvisionReport(installed, (), changed)

        update = self._root_command(
            [str(APT_GET), "update"],
            timeout=self.timeout_seconds,
        )
        if update.returncode != 0:
            raise RuntimeProvisionError(
                "NexaOS could not refresh signed Debian package metadata. "
                "Check the network and configured repositories, then retry."
            )

        install = self._root_command(
            [
                str(APT_GET),
                "install",
                "--yes",
                "--no-install-recommends",
                *missing,
            ],
            timeout=self.timeout_seconds,
        )
        if install.returncode != 0:
            raise RuntimeProvisionError(
                "The Windows runtime installation did not complete. "
                "No Windows program was launched; retry runtime repair."
            )

        installed_after = self._installed_packages()
        installed_after_set = set(installed_after)
        still_missing = tuple(
            item for item in REQUIRED_PACKAGES if item not in installed_after_set
        )
        if still_missing:
            raise RuntimeProvisionError(
                "Runtime repair finished without verifying every required package: "
                + ", ".join(still_missing)
            )
        return RuntimeProvisionReport(installed_after, (), True)
