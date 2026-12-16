#!/usr/bin/env python3
"""Read-only diagnostics for the Linux NTSYNC kernel interface.

The device's presence is a host capability signal only. It does not prove that
the selected Wine/Proton build has enabled or is currently using NTSYNC.
NexaOS never loads the module, changes device permissions, or upgrades kernels.
"""
from __future__ import annotations

import gzip
import os
import platform
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

MAX_KERNEL_CONFIG_BYTES = 2 * 1024 * 1024
_KERNEL_RELEASE_RE = re.compile(r"^[A-Za-z0-9_.+-]{1,128}$")
_CONFIG_ENABLED_RE = re.compile(r"^CONFIG_NTSYNC=([ymn])$")


@dataclass(frozen=True)
class NtsyncHostStatus:
    """Observed NTSYNC host state; availability is not a Wine/Proton usage claim."""

    state: str
    kernel_release: str
    kernel_config: str | None
    module_loaded: bool
    device_accessible: bool
    detail: str

    @property
    def status_label(self) -> str:
        return {
            "available": "Available to the current user",
            "permission_denied": "Device found, access denied",
            "invalid_device_node": "Unexpected device node",
            "module_not_loaded": "Kernel module not loaded",
            "kernel_config_disabled": "Disabled in kernel configuration",
            "device_node_missing": "Kernel support present, device node missing",
            "inspection_failed": "Unable to inspect host state",
            "not_detected": "Not detected",
        }.get(self.state, "Unknown")


def _read_kernel_config(kernel_release: str) -> str | None:
    """Read a bounded root-owned kernel config without following symlinks."""
    if not _KERNEL_RELEASE_RE.fullmatch(kernel_release):
        return None

    candidates = (
        (Path("/boot") / f"config-{kernel_release}", False),
        (Path("/proc/config.gz"), True),
    )
    for path, compressed in candidates:
        try:
            info = path.lstat()
            if (
                stat.S_ISLNK(info.st_mode)
                or not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0
                or info.st_mode & 0o022
                or not compressed and info.st_size > MAX_KERNEL_CONFIG_BYTES
            ):
                continue

            if compressed:
                with gzip.open(path, "rb") as stream:
                    payload = stream.read(MAX_KERNEL_CONFIG_BYTES + 1)
            else:
                with path.open("rb") as stream:
                    payload = stream.read(MAX_KERNEL_CONFIG_BYTES + 1)

            if len(payload) > MAX_KERNEL_CONFIG_BYTES:
                continue
            return payload.decode("utf-8", errors="strict")
        except (OSError, EOFError, UnicodeDecodeError, gzip.BadGzipFile):
            continue
    return None


def _parse_ntsync_config(config_text: str | None) -> str | None:
    if not isinstance(config_text, str):
        return None
    for line in config_text.splitlines():
        line = line.strip()
        if line == "# CONFIG_NTSYNC is not set":
            return "n"
        match = _CONFIG_ENABLED_RE.fullmatch(line)
        if match:
            return match.group(1)
    return None


def inspect_ntsync_host(
    *,
    kernel_release: str | None = None,
    device_path: Path | str = Path("/dev/ntsync"),
    module_path: Path | str = Path("/sys/module/ntsync"),
    config_reader: Callable[[str], str | None] = _read_kernel_config,
    device_lstat: Callable[[Path], object] = os.lstat,
    module_lstat: Callable[[Path], object] = os.lstat,
    device_access: Callable[[Path, int], bool] = os.access,
) -> NtsyncHostStatus:
    """Inspect only the current host; never load, open, or modify the NTSYNC device."""
    release = kernel_release if isinstance(kernel_release, str) else platform.release()
    if not isinstance(release, str) or not _KERNEL_RELEASE_RE.fullmatch(release):
        release = "unknown"

    try:
        config_text = config_reader(release)
    except (OSError, ValueError, RuntimeError):
        config_text = None
    kernel_config = _parse_ntsync_config(config_text)

    try:
        module_info = module_lstat(Path(module_path))
        module_loaded = (
            not stat.S_ISLNK(getattr(module_info, "st_mode", 0))
            and stat.S_ISDIR(getattr(module_info, "st_mode", 0))
        )
    except OSError:
        module_loaded = False

    device = Path(device_path)
    try:
        device_info = device_lstat(device)
    except FileNotFoundError:
        device_info = None
    except OSError:
        return NtsyncHostStatus(
            "inspection_failed", release, kernel_config, module_loaded, False,
            "NexaOS could not inspect /dev/ntsync. No permission or kernel changes were made.",
        )

    if device_info is not None:
        mode = getattr(device_info, "st_mode", 0)
        owner = getattr(device_info, "st_uid", -1)
        if stat.S_ISLNK(mode) or not stat.S_ISCHR(mode) or owner != 0:
            return NtsyncHostStatus(
                "invalid_device_node", release, kernel_config, module_loaded, False,
                "The expected NTSYNC path is not a root-owned character device; it is not treated as supported.",
            )
        try:
            accessible = bool(device_access(device, os.R_OK | os.W_OK))
        except OSError:
            accessible = False
        if accessible:
            return NtsyncHostStatus(
                "available", release, kernel_config, module_loaded, True,
                "The root-owned /dev/ntsync character device is accessible. This does not prove the selected Wine/Proton runtime is using NTSYNC.",
            )
        return NtsyncHostStatus(
            "permission_denied", release, kernel_config, module_loaded, False,
            "The NTSYNC device exists, but this user lacks read/write access. NexaOS does not change device permissions; Wine/Proton should use its supported fallback.",
        )

    if kernel_config == "n":
        state = "kernel_config_disabled"
        detail = "The running kernel configuration explicitly disables NTSYNC. No module loading or kernel changes were attempted."
    elif kernel_config == "m" and not module_loaded:
        state = "module_not_loaded"
        detail = "The running kernel was built with CONFIG_NTSYNC=m, but the module is not loaded. NexaOS does not load kernel modules automatically."
    elif kernel_config in {"y", "m"}:
        state = "device_node_missing"
        detail = "The kernel configuration or sysfs indicates NTSYNC support, but /dev/ntsync is missing. NexaOS does not create device nodes or change udev rules."
    else:
        state = "not_detected"
        detail = "No /dev/ntsync device was detected and the running kernel configuration could not confirm support. This is not treated as an available capability."
    return NtsyncHostStatus(
        state, release, kernel_config, module_loaded, False, detail
    )


__all__ = ["NtsyncHostStatus", "inspect_ntsync_host"]
