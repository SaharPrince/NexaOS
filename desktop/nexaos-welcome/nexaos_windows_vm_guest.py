#!/usr/bin/env python3
"""Managed per-user Windows guest and authenticated RemoteApp adapter.

The guest is created only from user-supplied installation media for which the
user explicitly confirms licensing. QEMU is managed through qemu:///session.
Remote Desktop is loopback-forwarded, Network Level Authentication is required,
and credentials are sent to FreeRDP 3 through its stdin argument channel.
No guest password or Windows image is downloaded or persisted by NexaOS.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from nexaos_compat_runtime import CompatibilityPlan, NexaCompatClient, NexaCompatError
from nexaos_windows_vm import SYSTEM_PATH, WindowsVmHostStatus

LIBVIRT_SESSION_URI = "qemu:///session"
MIN_GUEST_MEMORY_MIB = 4096
MAX_GUEST_MEMORY_MIB = 12288
MIN_GUEST_VCPUS = 2
MAX_GUEST_VCPUS = 8
MIN_GUEST_DISK_GIB = 64
MAX_GUEST_DISK_GIB = 256
MIN_DISK_HEADROOM_BYTES = 8 * 1024**3
MIN_ISO_BYTES = 128 * 1024**2
MAX_ISO_BYTES = 20 * 1024**3
MAX_METADATA_BYTES = 16 * 1024
_PROFILE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
_REMOTEAPP_ALIAS = re.compile(r"^\|\|[A-Za-z0-9_.-]{1,128}$")
_CREDENTIAL_TEXT_MAX = 512
_SESSION_ENV_KEYS = {
    "HOME", "USER", "LOGNAME", "LANG", "PATH", "DISPLAY", "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
    "DBUS_SESSION_BUS_ADDRESS", "XAUTHORITY",
}


@dataclass(frozen=True)
class WindowsVmGuestProfile:
    profile_id: str
    domain_name: str
    disk_path: Path
    iso_path: Path
    rdp_port: int
    memory_mib: int
    vcpus: int
    disk_gib: int
    install_media_attached: bool = True


@dataclass(frozen=True)
class WindowsVmAuthentication:
    profile_id: str
    rdp_port: int
    username: str


def _valid_profile_id(value: str) -> bool:
    return isinstance(value, str) and bool(_PROFILE_ID.fullmatch(value))


def _is_safe_regular_file(path: Path, *, owners: set[int]) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    return (
        not stat.S_ISLNK(info.st_mode)
        and stat.S_ISREG(info.st_mode)
        and info.st_uid in owners
        and not (info.st_mode & 0o022)
    )


def _validate_windows_iso(path: Path) -> bool:
    """Require a bounded, non-symlink ISO9660 image with a primary descriptor."""
    if not _is_safe_regular_file(path, owners={0, os.getuid()}):
        return False
    try:
        info = path.stat()
        if not MIN_ISO_BYTES <= info.st_size <= MAX_ISO_BYTES:
            return False
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        try:
            opened = os.fstat(descriptor)
            if opened.st_ino != info.st_ino or opened.st_dev != info.st_dev:
                return False
            os.lseek(descriptor, 32768, os.SEEK_SET)
            header = os.read(descriptor, 7)
            return len(header) == 7 and header[1:6] == b"CD001" and header[6] == 1
        finally:
            os.close(descriptor)
    except OSError:
        return False


class WindowsVmGuestManager:
    """Create and manage one private UEFI/TPM2 guest under the user's session."""

    def __init__(
        self,
        *,
        home: Path | str | None = None,
        host_status: WindowsVmHostStatus,
        system_path: str = SYSTEM_PATH,
        process_runner: Callable = subprocess.run,
        process_spawner: Callable = subprocess.Popen,
        iso_validator: Callable[[Path], bool] = _validate_windows_iso,
        disk_usage: Callable = shutil.disk_usage,
        port_binder: Callable = socket.socket,
    ) -> None:
        selected_home = Path(home) if home is not None else Path.home()
        try:
            self.home = selected_home.resolve(strict=True)
            home_info = self.home.stat()
        except OSError as error:
            raise NexaCompatError("The Windows VM home directory is unavailable.") from error
        if not self.home.is_dir() or home_info.st_uid != os.getuid():
            raise NexaCompatError("The Windows VM home directory has an unexpected owner or type.")
        if host_status is None or host_status.host_ready is not True:
            raise NexaCompatError("The optional Windows VM host preflight is not ready.")
        self.host_status = host_status
        self.system_path = system_path
        self._process_runner = process_runner
        self._process_spawner = process_spawner
        self._iso_validator = iso_validator
        self._disk_usage = disk_usage
        self._port_binder = port_binder
        self._tools = {
            "qemu-img": self._resolve_tool("qemu-img"),
            "virsh": self._resolve_tool("virsh"),
            "virt-viewer": self._resolve_tool("virt-viewer"),
        }

    def _resolve_tool(self, name: str) -> Path:
        candidate = shutil.which(name, path=self.system_path)
        if candidate is None:
            raise NexaCompatError(f"The optional Windows VM tool {name} is unavailable.")
        path = Path(candidate)
        try:
            info = path.lstat()
            resolved = path.resolve(strict=True)
            resolved_info = resolved.stat()
        except OSError as error:
            raise NexaCompatError(f"The optional Windows VM tool {name} cannot be inspected.") from error
        if (
            stat.S_ISLNK(info.st_mode)
            or not stat.S_ISREG(resolved_info.st_mode)
            or not os.access(resolved, os.X_OK)
        ):
            raise NexaCompatError(f"The optional Windows VM tool {name} is not a safe executable.")
        return resolved

    @property
    def storage_root(self) -> Path:
        return self.home / ".local" / "share" / "nexaos" / "compat" / "windows-vm"

    def _ensure_private_root(self) -> Path:
        root = self.storage_root
        relative = root.relative_to(self.home)
        cursor = self.home
        for component in relative.parts:
            cursor = cursor / component
            try:
                info = cursor.lstat()
            except FileNotFoundError:
                try:
                    cursor.mkdir(mode=0o700)
                    info = cursor.lstat()
                except OSError as error:
                    raise NexaCompatError("The private Windows VM storage directory cannot be created.") from error
            except OSError as error:
                raise NexaCompatError("The private Windows VM storage directory cannot be inspected.") from error
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
                raise NexaCompatError("The Windows VM storage path contains an unsafe directory.")
            if info.st_mode & 0o022:
                raise NexaCompatError("The Windows VM storage path is writable by other users.")
            if cursor == root and info.st_mode & 0o077:
                raise NexaCompatError("The Windows VM storage directory must have private 0700 permissions.")
        return root

    def _environment(self) -> dict[str, str]:
        values = {
            key: value for key, value in os.environ.items()
            if key in _SESSION_ENV_KEYS or key.startswith("LC_")
        }
        values["HOME"] = str(self.home)
        values["PATH"] = SYSTEM_PATH
        values["LIBVIRT_DEFAULT_URI"] = LIBVIRT_SESSION_URI
        return values

    def _run(self, command: list[str], *, timeout: float = 60.0, allow_failure: bool = False):
        try:
            result = self._process_runner(
                command,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                env=self._environment(),
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise NexaCompatError("The isolated Windows VM operation could not be completed.") from error
        if result.returncode != 0 and not allow_failure:
            raise NexaCompatError("The isolated Windows VM operation failed; no fallback command was attempted.")
        return result

    @staticmethod
    def _domain_name(profile_id: str) -> str:
        if not _valid_profile_id(profile_id):
            raise NexaCompatError("The Windows VM profile identifier is invalid.")
        return f"nexaos-windows-{profile_id}"

    def _allocate_loopback_port(self, profile_id: str) -> int:
        digest = hashlib.sha256(profile_id.encode("ascii")).digest()
        start = 43000 + int.from_bytes(digest[:2], "big") % 1000
        for offset in range(1000):
            port = 43000 + ((start - 43000 + offset) % 1000)
            sock = self._port_binder(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.bind(("127.0.0.1", port))
                return port
            except OSError:
                pass
            finally:
                sock.close()
        raise NexaCompatError("No free loopback-only RDP forwarding port is available.")

    def _metadata_path(self, profile_id: str) -> Path:
        if not _valid_profile_id(profile_id):
            raise NexaCompatError("The Windows VM profile identifier is invalid.")
        return self.storage_root / f"{profile_id}.json"

    def _write_metadata(self, payload: dict[str, object]) -> None:
        root = self._ensure_private_root()
        destination = self._metadata_path(str(payload["profile_id"]))
        descriptor = -1
        temporary: Path | None = None
        try:
            descriptor, name = tempfile.mkstemp(prefix=".guest-profile-", suffix=".tmp", dir=root)
            temporary = Path(name)
            os.fchmod(descriptor, 0o600)
            encoded = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
            if len(encoded) > MAX_METADATA_BYTES:
                raise NexaCompatError("The Windows VM profile metadata exceeded its size limit.")
            with os.fdopen(descriptor, "wb") as stream:
                descriptor = -1
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
            temporary = None
        except NexaCompatError:
            raise
        except OSError as error:
            raise NexaCompatError("The private Windows VM profile could not be saved.") from error
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary is not None:
                try:
                    temporary.unlink()
                except OSError:
                    pass

    def load_profile(self, profile_id: str) -> WindowsVmGuestProfile:
        metadata = self._metadata_path(profile_id)
        if not _is_safe_regular_file(metadata, owners={os.getuid()}):
            raise NexaCompatError("The Windows VM profile metadata is missing or unsafe.")
        try:
            info = metadata.stat()
            if info.st_mode & 0o077 or info.st_size > MAX_METADATA_BYTES:
                raise NexaCompatError("The Windows VM profile metadata is not private or is too large.")
            raw = metadata.read_text(encoding="utf-8")
            payload = json.loads(raw)
        except NexaCompatError:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise NexaCompatError("The Windows VM profile metadata cannot be read.") from error

        domain = self._domain_name(profile_id)
        expected_disk = (self.storage_root / f"{profile_id}.qcow2").resolve(strict=False)
        if (
            not isinstance(payload, dict)
            or payload.get("schema_version") != 1
            or payload.get("profile_id") != profile_id
            or payload.get("domain_name") != domain
            or payload.get("disk_path") != str(expected_disk)
            or payload.get("license_attested") is not True
        ):
            raise NexaCompatError("The Windows VM profile metadata failed validation.")
        try:
            port = payload["rdp_port"]
            memory = payload["memory_mib"]
            vcpus = payload["vcpus"]
            disk_gib = payload["disk_gib"]
            iso = Path(payload["iso_path"])
            install_media_attached = payload.get("install_media_attached", True)
        except (KeyError, TypeError) as error:
            raise NexaCompatError("The Windows VM profile metadata is incomplete.") from error
        if (
            type(port) is not int or not 43000 <= port < 44000
            or type(memory) is not int or not MIN_GUEST_MEMORY_MIB <= memory <= MAX_GUEST_MEMORY_MIB
            or type(vcpus) is not int or not MIN_GUEST_VCPUS <= vcpus <= MAX_GUEST_VCPUS
            or type(disk_gib) is not int or not MIN_GUEST_DISK_GIB <= disk_gib <= MAX_GUEST_DISK_GIB
            or not iso.is_absolute()
            or type(install_media_attached) is not bool
        ):
            raise NexaCompatError("The Windows VM profile metadata contains invalid resource values.")
        disk_path = expected_disk
        if not _is_safe_regular_file(disk_path, owners={os.getuid()}):
            raise NexaCompatError("The managed Windows VM disk image is missing or unsafe.")
        if disk_path.stat().st_mode & 0o077:
            raise NexaCompatError("The managed Windows VM disk image is not private.")
        return WindowsVmGuestProfile(
            profile_id=profile_id,
            domain_name=domain,
            disk_path=disk_path,
            iso_path=iso,
            rdp_port=port,
            memory_mib=memory,
            vcpus=vcpus,
            disk_gib=disk_gib,
            install_media_attached=install_media_attached,
        )

    def _domain_xml(self, profile: WindowsVmGuestProfile) -> str:
        root = ET.Element("domain", {"type": "kvm"})
        ET.SubElement(root, "name").text = profile.domain_name
        ET.SubElement(root, "memory", {"unit": "MiB"}).text = str(profile.memory_mib)
        ET.SubElement(root, "currentMemory", {"unit": "MiB"}).text = str(profile.memory_mib)
        ET.SubElement(root, "vcpu", {"placement": "static"}).text = str(profile.vcpus)

        os_node = ET.SubElement(root, "os", {"firmware": "efi"})
        ET.SubElement(os_node, "type", {"arch": "x86_64", "machine": "q35"}).text = "hvm"
        firmware = ET.SubElement(os_node, "firmware")
        ET.SubElement(firmware, "feature", {"enabled": "yes", "name": "secure-boot"})
        ET.SubElement(firmware, "feature", {"enabled": "yes", "name": "enrolled-keys"})
        # Boot the installed disk first after setup; the ISO remains a fallback
        # only while the target disk is blank.
        ET.SubElement(os_node, "boot", {"dev": "hd"})
        ET.SubElement(os_node, "boot", {"dev": "cdrom"})

        features = ET.SubElement(root, "features")
        ET.SubElement(features, "acpi")
        ET.SubElement(features, "apic")
        ET.SubElement(features, "smm", {"state": "on"})
        ET.SubElement(root, "cpu", {"mode": "host-model", "check": "partial"})
        ET.SubElement(root, "clock", {"offset": "localtime"})

        devices = ET.SubElement(root, "devices")
        disk = ET.SubElement(devices, "disk", {"type": "file", "device": "disk"})
        ET.SubElement(disk, "driver", {"name": "qemu", "type": "qcow2"})
        ET.SubElement(disk, "source", {"file": str(profile.disk_path)})
        ET.SubElement(disk, "target", {"dev": "sda", "bus": "sata"})

        cdrom = ET.SubElement(devices, "disk", {"type": "file", "device": "cdrom"})
        ET.SubElement(cdrom, "driver", {"name": "qemu", "type": "raw"})
        ET.SubElement(cdrom, "source", {"file": str(profile.iso_path)})
        ET.SubElement(cdrom, "target", {"dev": "sdb", "bus": "sata"})
        ET.SubElement(cdrom, "readonly")

        interface = ET.SubElement(devices, "interface", {"type": "user"})
        ET.SubElement(interface, "backend", {"type": "passt"})
        forwarding = ET.SubElement(
            interface, "portForward", {"proto": "tcp", "address": "127.0.0.1"}
        )
        ET.SubElement(
            forwarding, "range", {"start": str(profile.rdp_port), "to": "3389"}
        )
        ET.SubElement(interface, "model", {"type": "e1000e"})

        graphics = ET.SubElement(
            devices, "graphics",
            {"type": "spice", "autoport": "yes", "listen": "127.0.0.1"},
        )
        ET.SubElement(graphics, "listen", {"type": "address", "address": "127.0.0.1"})
        video = ET.SubElement(devices, "video")
        ET.SubElement(video, "model", {"type": "vga", "heads": "1"})
        ET.SubElement(devices, "input", {"type": "tablet", "bus": "usb"})
        tpm = ET.SubElement(devices, "tpm", {"model": "tpm-crb"})
        ET.SubElement(
            tpm, "backend",
            {"type": "emulator", "version": "2.0", "persistent_state": "yes"},
        )
        return ET.tostring(root, encoding="unicode")

    def create_install_guest(
        self,
        *,
        profile_id: str,
        installation_iso: Path | str,
        license_confirmed: bool,
        memory_mib: int = 4096,
        vcpus: int = 2,
        disk_gib: int = 80,
    ) -> WindowsVmGuestProfile:
        """Create and start an install VM; the user completes Windows setup in its console."""
        if license_confirmed is not True:
            raise NexaCompatError("A user confirmation of valid Windows media and licensing is required.")
        domain_name = self._domain_name(profile_id)
        if (
            type(memory_mib) is not int or not MIN_GUEST_MEMORY_MIB <= memory_mib <= MAX_GUEST_MEMORY_MIB
            or type(vcpus) is not int or not MIN_GUEST_VCPUS <= vcpus <= MAX_GUEST_VCPUS
            or type(disk_gib) is not int or not MIN_GUEST_DISK_GIB <= disk_gib <= MAX_GUEST_DISK_GIB
        ):
            raise NexaCompatError("The Windows VM CPU, memory, or disk allocation is outside the supported bounds.")
        iso = Path(installation_iso)
        if not iso.is_absolute() or not self._iso_validator(iso):
            raise NexaCompatError("The selected Windows installation ISO is missing, unsafe, or invalid.")

        root = self._ensure_private_root()
        metadata = self._metadata_path(profile_id)
        disk = root / f"{profile_id}.qcow2"
        for candidate in (metadata, disk):
            try:
                candidate.lstat()
                raise NexaCompatError("A Windows VM profile or disk already exists; it will not be overwritten.")
            except FileNotFoundError:
                pass
            except OSError as error:
                raise NexaCompatError("The selected Windows VM storage path cannot be inspected.") from error

        memory_available = self.host_status.available_memory_bytes
        if memory_available < memory_mib * 1024**2 + 2 * 1024**3:
            raise NexaCompatError("The host does not have enough available memory for this VM allocation.")
        if self.host_status.logical_cpus < vcpus:
            raise NexaCompatError("The host does not have enough logical CPUs for this VM allocation.")
        required_disk = disk_gib * 1024**3 + MIN_DISK_HEADROOM_BYTES
        try:
            free_disk = int(self._disk_usage(root).free)
        except (OSError, AttributeError, TypeError, ValueError) as error:
            raise NexaCompatError("The Windows VM free-space check failed.") from error
        if free_disk < required_disk:
            raise NexaCompatError("The host needs the full preallocated guest disk plus 8 GiB of free headroom.")

        domains = self._run([
            str(self._tools["virsh"]), "--connect", LIBVIRT_SESSION_URI, "list", "--all", "--name"
        ])
        if domain_name in {line.strip() for line in domains.stdout.splitlines()}:
            raise NexaCompatError("A libvirt domain with this NexaOS profile name already exists.")

        port = self._allocate_loopback_port(profile_id)
        profile = WindowsVmGuestProfile(
            profile_id=profile_id,
            domain_name=domain_name,
            disk_path=disk,
            iso_path=iso.resolve(strict=True),
            rdp_port=port,
            memory_mib=memory_mib,
            vcpus=vcpus,
            disk_gib=disk_gib,
        )

        disk_creation_attempted = False
        metadata_written = False
        domain_defined = False
        try:
            disk_creation_attempted = True
            self._run([
                str(self._tools["qemu-img"]), "create", "-f", "qcow2",
                "-o", "compat=1.1,preallocation=falloc",
                str(disk), f"{disk_gib}G",
            ], timeout=180.0)
            disk_info = self._run([
                str(self._tools["qemu-img"]), "info", "--output=json", str(disk)
            ], timeout=30.0)
            try:
                info = json.loads(disk_info.stdout)
            except (TypeError, json.JSONDecodeError) as error:
                raise NexaCompatError("The created Windows VM disk could not be verified.") from error
            if (
                not isinstance(info, dict)
                or info.get("format") != "qcow2"
                or info.get("virtual-size") != disk_gib * 1024**3
            ):
                raise NexaCompatError("The created Windows VM disk failed its format or size check.")
            if not _is_safe_regular_file(disk, owners={os.getuid()}):
                raise NexaCompatError("The created Windows VM disk has an unexpected owner or type.")
            os.chmod(disk, 0o600)

            self._write_metadata({
                "schema_version": 1,
                "profile_id": profile.profile_id,
                "domain_name": profile.domain_name,
                "disk_path": str(profile.disk_path),
                "iso_path": str(profile.iso_path),
                "rdp_port": profile.rdp_port,
                "memory_mib": profile.memory_mib,
                "vcpus": profile.vcpus,
                "disk_gib": profile.disk_gib,
                "install_media_attached": True,
                "license_attested": True,
            })
            metadata_written = True

            xml_payload = self._domain_xml(profile)
            descriptor, xml_name = tempfile.mkstemp(prefix=".domain-", suffix=".xml", dir=root)
            xml_path = Path(xml_name)
            try:
                os.fchmod(descriptor, 0o600)
                with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                    descriptor = -1
                    stream.write(xml_payload)
                    stream.flush()
                    os.fsync(stream.fileno())
                self._run([
                    str(self._tools["virsh"]), "--connect", LIBVIRT_SESSION_URI,
                    "define", "--validate", str(xml_path),
                ], timeout=60.0)
                domain_defined = True
            finally:
                if descriptor >= 0:
                    os.close(descriptor)
                try:
                    xml_path.unlink()
                except FileNotFoundError:
                    pass

            # If start fails, preserve the validated domain and disk for repair.
            self._run([
                str(self._tools["virsh"]), "--connect", LIBVIRT_SESSION_URI,
                "start", domain_name,
            ], timeout=120.0)
            return profile
        except Exception:
            if disk_creation_attempted and not domain_defined:
                try:
                    if _is_safe_regular_file(disk, owners={os.getuid()}):
                        disk.unlink()
                except OSError:
                    pass
                if metadata_written:
                    try:
                        if _is_safe_regular_file(metadata, owners={os.getuid()}):
                            metadata.unlink()
                    except OSError:
                        pass
            raise

    def guest_state(self, profile_id: str) -> str:
        profile = self.load_profile(profile_id)
        result = self._run([
            str(self._tools["virsh"]), "--connect", LIBVIRT_SESSION_URI,
            "domstate", profile.domain_name,
        ])
        state = result.stdout.strip().splitlines()[0].casefold() if result.stdout.strip() else ""
        if state not in {"running", "shut off", "shutoff", "paused", "crashed", "pmsuspended"}:
            raise NexaCompatError("The managed Windows VM returned an unknown libvirt state.")
        return state

    def start_guest(self, profile_id: str) -> None:
        profile = self.load_profile(profile_id)
        state = self.guest_state(profile_id)
        if state == "running":
            return
        if state in {"shut off", "shutoff", "crashed"}:
            self._run([
                str(self._tools["virsh"]), "--connect", LIBVIRT_SESSION_URI,
                "start", profile.domain_name,
            ], timeout=120.0)
            return
        raise NexaCompatError("The Windows VM must be shut off before this start operation.")

    def shutdown_guest(self, profile_id: str) -> None:
        profile = self.load_profile(profile_id)
        if self.guest_state(profile_id) != "running":
            return
        self._run([
            str(self._tools["virsh"]), "--connect", LIBVIRT_SESSION_URI,
            "shutdown", profile.domain_name,
        ], timeout=60.0)

    def finish_installation(self, profile_id: str) -> None:
        """Eject the Windows installer ISO from the persistent and live guest."""
        profile = self.load_profile(profile_id)
        if not profile.install_media_attached:
            return
        state = self.guest_state(profile_id)
        if state not in {"running", "shut off", "shutoff"}:
            raise NexaCompatError(
                "The Windows guest must be running or shut off before installation media can be ejected."
            )
        command = [
            str(self._tools["virsh"]), "--connect", LIBVIRT_SESSION_URI,
            "change-media", profile.domain_name, "sdb", "--eject", "--config",
        ]
        if state == "running":
            command.append("--live")
        self._run(command, timeout=60.0)

        # Record the media state only after libvirt confirms the eject operation.
        self._write_metadata({
            "schema_version": 1,
            "profile_id": profile.profile_id,
            "domain_name": profile.domain_name,
            "disk_path": str(profile.disk_path),
            "iso_path": str(profile.iso_path),
            "rdp_port": profile.rdp_port,
            "memory_mib": profile.memory_mib,
            "vcpus": profile.vcpus,
            "disk_gib": profile.disk_gib,
            "install_media_attached": False,
            "license_attested": True,
        })

    def open_install_console(self, profile_id: str):
        profile = self.load_profile(profile_id)
        if self.guest_state(profile_id) != "running":
            raise NexaCompatError("Start the managed Windows VM before opening its console.")
        try:
            return self._process_spawner(
                [
                    str(self._tools["virt-viewer"]), "--connect",
                    LIBVIRT_SESSION_URI, "--wait", profile.domain_name,
                ],
                close_fds=True,
                env=self._environment(),
            )
        except OSError as error:
            raise NexaCompatError("The managed Windows installation console could not be opened.") from error


class WindowsVmRemoteAppAdapter:
    """Authenticate with FreeRDP 3 and request only a server-published RemoteApp."""

    def __init__(
        self,
        *,
        freerdp_executable: Path | str | None = None,
        system_path: str = SYSTEM_PATH,
        process_runner: Callable = subprocess.run,
        process_spawner: Callable = subprocess.Popen,
        home: Path | str | None = None,
    ) -> None:
        self.home = Path(home if home is not None else Path.home()).resolve(strict=True)
        candidate = freerdp_executable or shutil.which("xfreerdp3", path=system_path)
        if candidate is None:
            raise NexaCompatError("FreeRDP 3 (xfreerdp3) is required for the secure RemoteApp adapter.")
        path = Path(candidate)
        if not _is_safe_regular_file(path, owners={0, os.getuid()}) or not os.access(path, os.X_OK):
            raise NexaCompatError("The FreeRDP 3 executable is not a safe regular executable.")
        self.freerdp_executable = path.resolve(strict=True)
        self._process_runner = process_runner
        self._process_spawner = process_spawner

    def _environment(self) -> dict[str, str]:
        values = {
            key: value for key, value in os.environ.items()
            if key in _SESSION_ENV_KEYS or key.startswith("LC_")
        }
        values["HOME"] = str(self.home)
        values["PATH"] = SYSTEM_PATH
        return values

    @staticmethod
    def _credential_arguments(
        *,
        port: int,
        username: str,
        password: str,
        domain: str | None,
        trust_on_first_use: bool,
        app_alias: str | None = None,
        auth_only: bool = False,
    ) -> bytes:
        if type(port) is not int or not 43000 <= port < 44000:
            raise NexaCompatError("The Windows guest RDP port is outside the loopback allocation range.")
        for label, value, maximum in (
            ("username", username, _CREDENTIAL_TEXT_MAX),
            ("password", password, _CREDENTIAL_TEXT_MAX),
        ):
            if (
                not isinstance(value, str) or not value or len(value) > maximum
                or any(ord(character) < 32 or ord(character) == 127 for character in value)
            ):
                raise NexaCompatError(f"The Windows guest {label} is invalid.")
        if domain is not None and (
            not isinstance(domain, str) or not domain or len(domain) > 128
            or any(ord(character) < 32 or ord(character) == 127 for character in domain)
        ):
            raise NexaCompatError("The Windows guest domain is invalid.")
        if trust_on_first_use is not True:
            raise NexaCompatError(
                "The first RDP certificate must be explicitly trusted; certificate checks cannot be disabled."
            )
        if app_alias is not None and (
            not isinstance(app_alias, str) or not _REMOTEAPP_ALIAS.fullmatch(app_alias)
        ):
            raise NexaCompatError("Only a validated server-published RemoteApp alias may be launched.")

        arguments = [
            f"/v:127.0.0.1:{port}",
            f"/u:{username}",
            "/sec:nla",
            "/cert:tofu",
            "/clipboard:direction-to:off,files-to:off",
            f"/p:{password}",
        ]
        if domain is not None:
            arguments.append(f"/d:{domain}")
        if app_alias is not None:
            arguments.append(f"/app:program:{app_alias}")
        if auth_only:
            arguments.append("/auth-only")
        # FreeRDP 3 documents one command-line argument per line for this channel.
        # Credentials never appear in /proc/<pid>/cmdline or the parent argv.
        return ("\n".join(arguments) + "\n").encode("utf-8")

    def authenticate(
        self,
        *,
        profile_id: str,
        port: int,
        username: str,
        password: str,
        domain: str | None = None,
        trust_on_first_use: bool = False,
    ) -> WindowsVmAuthentication:
        payload = self._credential_arguments(
            port=port,
            username=username,
            password=password,
            domain=domain,
            trust_on_first_use=trust_on_first_use,
            auth_only=True,
        )
        try:
            result = self._process_runner(
                [str(self.freerdp_executable), "/args-from:stdin"],
                input=payload,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                env=self._environment(),
                timeout=30.0,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise NexaCompatError("The Windows guest NLA authentication check could not be completed.") from error
        if result.returncode != 0:
            raise NexaCompatError(
                "The Windows guest rejected NLA authentication or the RDP certificate was not trusted."
            )
        return WindowsVmAuthentication(profile_id, port, username)

    def launch_published_app(
        self,
        *,
        profile: WindowsVmGuestProfile,
        authentication: WindowsVmAuthentication,
        plan: CompatibilityPlan,
        app_alias: str,
        username: str,
        password: str,
        domain: str | None = None,
        trust_on_first_use: bool = False,
    ):
        if (
            plan.status != "ready"
            or plan.launch_permitted is not True
            or plan.backend != "windows_vm"
            or authentication.profile_id != profile.profile_id
            or authentication.rdp_port != profile.rdp_port
            or authentication.username != username
        ):
            raise NexaCompatError("NexaCompat did not authorize this authenticated Windows VM workload.")
        payload = self._credential_arguments(
            port=profile.rdp_port,
            username=username,
            password=password,
            domain=domain,
            trust_on_first_use=trust_on_first_use,
            app_alias=app_alias,
        )
        try:
            process = self._process_spawner(
                [str(self.freerdp_executable), "/args-from:stdin"],
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                env=self._environment(),
            )
            if process.stdin is None:
                process.kill()
                raise NexaCompatError("FreeRDP did not create its protected credential input channel.")
            process.stdin.write(payload)
            process.stdin.flush()
            process.stdin.close()
            return process
        except NexaCompatError:
            raise
        except (OSError, BrokenPipeError) as error:
            raise NexaCompatError("The published Windows RemoteApp could not be started.") from error

    def launch_windows_application(
        self,
        *,
        client: NexaCompatClient,
        guest_manager: WindowsVmGuestManager,
        profile_id: str,
        app_alias: str,
        username: str,
        password: str,
        domain: str | None = None,
        trust_on_first_use: bool = False,
        anti_cheat: str = "unknown",
        graphics: str = "none",
        system_path: str = SYSTEM_PATH,
    ):
        """Authenticate, plan through NexaCompat, then request the published app."""
        profile = guest_manager.load_profile(profile_id)
        if anti_cheat != "not_required":
            raise NexaCompatError(
                "The Windows VM fallback is restricted to applications explicitly verified as not requiring anti-cheat."
            )
        if graphics != "none":
            raise NexaCompatError(
                "The Windows VM fallback has no verified Direct3D GPU path and cannot launch this graphics workload."
            )
        # Validate credentials and the published alias before making a network
        # connection, so malformed requests never send credentials to the guest.
        self._credential_arguments(
            port=profile.rdp_port,
            username=username,
            password=password,
            domain=domain,
            trust_on_first_use=trust_on_first_use,
            app_alias=app_alias,
        )
        if guest_manager.guest_state(profile_id) != "running":
            raise NexaCompatError("The managed Windows guest is not running.")
        authentication = self.authenticate(
            profile_id=profile_id,
            port=profile.rdp_port,
            username=username,
            password=password,
            domain=domain,
            trust_on_first_use=trust_on_first_use,
        )
        plan = client.plan_windows_workload(
            home=guest_manager.home,
            anti_cheat=anti_cheat,
            graphics=graphics,
            system_path=system_path,
            windows_vm_session_authenticated=True,
            prefer_windows_vm=True,
        )
        if plan.backend != "windows_vm" or plan.launch_permitted is not True:
            raise NexaCompatError(
                "The Windows VM is not an eligible backend for this application's graphics or publisher policy."
            )
        return self.launch_published_app(
            profile=profile,
            authentication=authentication,
            plan=plan,
            app_alias=app_alias,
            username=username,
            password=password,
            domain=domain,
            trust_on_first_use=trust_on_first_use,
        )
