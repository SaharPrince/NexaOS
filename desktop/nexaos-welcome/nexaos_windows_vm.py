#!/usr/bin/env python3
"""Read-only host preflight for the optional Windows-VM compatibility path.

A successful host preflight is not a launch backend. NexaCompat still requires
a managed, licensed Windows guest and an authenticated RemoteApp bridge before
it may plan or launch a Windows workload through a VM.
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

SYSTEM_PATH = "/usr/bin:/usr/games:/bin"
MIN_AVAILABLE_MEMORY_BYTES = 6 * 1024**3
MIN_FREE_DISK_BYTES = 88 * 1024**3
MIN_LOGICAL_CPUS = 4
MIN_LIBVIRT_VERSION = (9, 0, 0)


def _read_libvirt_daemon_version(virsh: Path) -> tuple[int, int, int] | None:
    """Read the active per-user libvirt daemon version without changing host state."""
    try:
        result = subprocess.run(
            [
                str(virsh),
                "--connect",
                "qemu:///session",
                "version",
                "--daemon",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            close_fds=True,
            env={
                "HOME": str(Path.home()),
                "PATH": SYSTEM_PATH,
                "LANG": "C",
            },
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0 or not isinstance(result.stdout, str):
        return None
    match = re.search(
        r"(?m)^Running against daemon:\s*(\d+)\.(\d+)\.(\d+)(?:\s|$)",
        result.stdout,
    )
    if match is None:
        return None
    return tuple(int(part, 10) for part in match.groups())


@dataclass(frozen=True)
class WindowsVmHostStatus:
    """Observed host prerequisites; never represents guest/application readiness."""

    state: str
    missing_tools: tuple[str, ...]
    kvm_device_accessible: bool
    qemu_available: bool
    libvirt_available: bool
    remote_app_client_available: bool
    libvirt_session_socket_available: bool
    available_memory_bytes: int
    free_disk_bytes: int
    logical_cpus: int
    detail: str
    libvirt_version: tuple[int, int, int] | None = None

    @property
    def host_ready(self) -> bool:
        return self.state == "host_ready_guest_not_configured"

    @property
    def status_label(self) -> str:
        labels = {
            "host_tools_missing": "Optional host tools are not installed",
            "kvm_unavailable": "KVM is unavailable or inaccessible",
            "libvirt_session_unavailable": "No active user-session libvirt socket",
            "libvirt_version_unknown": "Could not verify the user-session libvirt daemon version",
            "libvirt_version_unsupported": "The user-session libvirt daemon is too old for the passt network backend",
            "resource_limited": "Host resources are below the conservative minimum",
            "host_ready_guest_not_configured": "Host ready; Windows guest bridge not configured",
            "inspection_failed": "Host preflight could not be completed",
        }
        return labels.get(self.state, "Host preflight status unknown")


def _find_system_executable(
    names: tuple[str, ...],
    system_path: str,
) -> Path | None:
    """Find a fixed-name system tool without accepting symlinked entry points."""
    for name in names:
        candidate = shutil.which(name, path=system_path)
        if candidate is None:
            continue
        path = Path(candidate)
        try:
            info = path.lstat()
            resolved = path.resolve(strict=True)
            resolved_info = resolved.stat()
        except OSError:
            continue
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(resolved_info.st_mode)
            or not os.access(resolved, os.X_OK)
        ):
            continue
        return resolved
    return None


def _probe_kvm_device(path: Path) -> bool:
    """Check a root-owned KVM character device and open it read/write, without ioctl."""
    descriptor = -1
    try:
        before = path.lstat()
        if (
            stat.S_ISLNK(before.st_mode)
            or not stat.S_ISCHR(before.st_mode)
            or before.st_uid != 0
            or before.st_mode & 0o002
        ):
            return False
        flags = os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        after = os.fstat(descriptor)
        return (
            stat.S_ISCHR(after.st_mode)
            and after.st_uid == 0
            and not (after.st_mode & 0o002)
            and after.st_dev == before.st_dev
            and after.st_ino == before.st_ino
        )
    except OSError:
        return False
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _available_memory_bytes(path: Path) -> int:
    """Read MemAvailable from procfs; zero means that no trustworthy value exists."""
    try:
        with path.open("r", encoding="ascii") as stream:
            for line in stream:
                if not line.startswith("MemAvailable:"):
                    continue
                fields = line.split()
                if len(fields) < 2:
                    return 0
                value = int(fields[1], 10)
                if value < 0:
                    return 0
                unit = fields[2].lower() if len(fields) > 2 else "kb"
                if unit == "kb":
                    return value * 1024
                if unit == "b":
                    return value
                return 0
    except (OSError, UnicodeError, ValueError):
        return 0
    return 0


def _libvirt_session_socket_available(runtime_dir: Path | None) -> bool:
    """Inspect existing per-user libvirt sockets without activating a service."""
    if runtime_dir is None:
        return False
    socket_root = runtime_dir / "libvirt"
    for name in ("virtqemud-sock", "libvirt-sock"):
        candidate = socket_root / name
        try:
            info = candidate.lstat()
        except OSError:
            continue
        if (
            stat.S_ISSOCK(info.st_mode)
            and info.st_uid == os.getuid()
            and not stat.S_ISLNK(info.st_mode)
        ):
            return True
    return False


def inspect_windows_vm_host(
    *,
    home: Path | str | None = None,
    system_path: str = SYSTEM_PATH,
    device_path: Path | str = Path("/dev/kvm"),
    meminfo_path: Path | str = Path("/proc/meminfo"),
    runtime_dir: Path | str | None = None,
    executable_finder: Callable[[tuple[str, ...], str], Path | None] = _find_system_executable,
    kvm_probe: Callable[[Path], bool] = _probe_kvm_device,
    memory_reader: Callable[[Path], int] = _available_memory_bytes,
    libvirt_version_reader: Callable[[Path], tuple[int, int, int] | None] = _read_libvirt_daemon_version,
    disk_usage: Callable = shutil.disk_usage,
    cpu_count: Callable[[], int | None] = os.cpu_count,
) -> WindowsVmHostStatus:
    """Inspect optional VM prerequisites only; do not install, start, or reconfigure anything."""
    selected_home = Path(home) if home is not None else Path.home()
    selected_runtime_dir = (
        Path(runtime_dir)
        if runtime_dir is not None
        else (Path(os.environ["XDG_RUNTIME_DIR"]) if os.environ.get("XDG_RUNTIME_DIR") else None)
    )

    qemu = executable_finder(("qemu-system-x86_64",), system_path)
    qemu_img = executable_finder(("qemu-img",), system_path)
    virsh = executable_finder(("virsh",), system_path)
    remote_app = executable_finder(("xfreerdp3",), system_path)
    passt = executable_finder(("passt",), system_path)
    swtpm = executable_finder(("swtpm",), system_path)
    viewer = executable_finder(("virt-viewer",), system_path)
    missing_tools = tuple(
        name
        for name, found in (
            ("qemu-system-x86_64", qemu),
            ("qemu-img", qemu_img),
            ("virsh", virsh),
            ("FreeRDP 3 (xfreerdp3)", remote_app),
            ("passt", passt),
            ("swtpm", swtpm),
            ("virt-viewer", viewer),
        )
        if found is None
    )

    kvm_ready = bool(kvm_probe(Path(device_path)))
    libvirt_socket = bool(_libvirt_session_socket_available(selected_runtime_dir))
    libvirt_version = (
        libvirt_version_reader(virsh)
        if virsh is not None and libvirt_socket and not missing_tools
        else None
    )

    try:
        available_memory = max(0, int(memory_reader(Path(meminfo_path))))
    except (OSError, TypeError, ValueError):
        available_memory = 0
    try:
        free_disk = max(0, int(disk_usage(selected_home).free))
    except (OSError, AttributeError, TypeError, ValueError):
        free_disk = 0
    try:
        logical_cpus = max(0, int(cpu_count() or 0))
    except (OSError, TypeError, ValueError):
        logical_cpus = 0

    if missing_tools:
        state = "host_tools_missing"
        details = "Missing optional tools: " + ", ".join(missing_tools) + "."
    elif not libvirt_socket:
        state = "libvirt_session_unavailable"
        details = "No existing per-user libvirt QEMU socket was found; the probe did not start a daemon."
    elif libvirt_version is None:
        state = "libvirt_version_unknown"
        details = "The active qemu:///session libvirt daemon version could not be verified."
    elif libvirt_version < MIN_LIBVIRT_VERSION:
        state = "libvirt_version_unsupported"
        details = (
            "The active qemu:///session libvirt daemon is "
            f"{'.'.join(str(part) for part in libvirt_version)}; "
            "the passt network backend requires libvirt 9.0.0 or newer."
        )
    elif not kvm_ready:
        state = "kvm_unavailable"
        details = "The /dev/kvm character device is absent, unsafe, or not accessible to this user."
    else:
        low_resources = []
        if available_memory < MIN_AVAILABLE_MEMORY_BYTES:
            low_resources.append("at least 6 GiB of currently available memory")
        if free_disk < MIN_FREE_DISK_BYTES:
            low_resources.append("at least 88 GiB of free storage")
        if logical_cpus < MIN_LOGICAL_CPUS:
            low_resources.append("at least 4 logical CPU threads")
        if low_resources:
            state = "resource_limited"
            details = "This host is below the conservative VM preflight minimum: " + ", ".join(low_resources) + "."
        else:
            state = "host_ready_guest_not_configured"
            details = (
                "KVM, QEMU, libvirt user-session socket, FreeRDP, and minimum host resources are present; "
                f"libvirt daemon {'.'.join(str(part) for part in libvirt_version)} supports the passt backend."
            )

    details += (
        " This is only a read-only host check: it does not install packages, start a VM, "
        "create a Windows guest, configure RDP, or permit a Windows application launch. "
        "A licensed guest, authenticated RemoteApp handshake, and reviewed isolation policy "
        "are still required."
    )
    return WindowsVmHostStatus(
        state=state,
        missing_tools=missing_tools,
        kvm_device_accessible=kvm_ready,
        qemu_available=qemu is not None,
        libvirt_available=virsh is not None,
        remote_app_client_available=remote_app is not None,
        libvirt_session_socket_available=libvirt_socket,
        available_memory_bytes=available_memory,
        free_disk_bytes=free_disk,
        logical_cpus=logical_cpus,
        detail=details,
        libvirt_version=libvirt_version,
    )


def failed_windows_vm_host_status(detail: str) -> WindowsVmHostStatus:
    """Build a non-ready status when the detector itself cannot be inspected."""
    return WindowsVmHostStatus(
        state="inspection_failed",
        missing_tools=(),
        kvm_device_accessible=False,
        qemu_available=False,
        libvirt_available=False,
        remote_app_client_available=False,
        libvirt_session_socket_available=False,
        available_memory_bytes=0,
        free_disk_bytes=0,
        logical_cpus=0,
        detail=f"Could not inspect the optional Windows VM host: {detail[:500]}",
    )
