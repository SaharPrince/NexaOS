from __future__ import annotations

import os
import socket
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from nexaos_windows_vm import (
    MIN_AVAILABLE_MEMORY_BYTES,
    MIN_FREE_DISK_BYTES,
    WindowsVmHostStatus,
    _probe_kvm_device,
    inspect_windows_vm_host,
)


class WindowsVmHostPreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="nexa-windows-vm-")
        self.root = Path(self.temporary.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.system = self.root / "system"
        self.system.mkdir()
        for name in ("qemu-system-x86_64", "qemu-img", "virsh", "xfreerdp3", "passt", "swtpm", "virt-viewer"):
            executable = self.system / name
            executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            executable.chmod(0o700)
        self.runtime_dir = self.root / "run-user"
        socket_dir = self.runtime_dir / "libvirt"
        socket_dir.mkdir(parents=True)
        self.socket_path = socket_dir / "virtqemud-sock"
        self.socket_server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket_server.bind(str(self.socket_path))
        self.meminfo = self.root / "meminfo"
        self.meminfo.write_text(
            f"MemTotal: 16384000 kB\nMemAvailable: {MIN_AVAILABLE_MEMORY_BYTES // 1024} kB\n",
            encoding="ascii",
        )

    def tearDown(self) -> None:
        self.socket_server.close()
        self.temporary.cleanup()

    def inspect(self, **overrides):
        options = {
            "home": self.home,
            "system_path": str(self.system),
            "runtime_dir": self.runtime_dir,
            "meminfo_path": self.meminfo,
            "kvm_probe": lambda _path: True,
            "disk_usage": lambda _path: SimpleNamespace(free=MIN_FREE_DISK_BYTES),
            "cpu_count": lambda: 4,
        }
        options.update(overrides)
        return inspect_windows_vm_host(**options)

    def test_reports_host_prerequisites_without_claiming_guest_readiness(self) -> None:
        status = self.inspect()

        self.assertEqual(status.state, "host_ready_guest_not_configured")
        self.assertTrue(status.host_ready)
        self.assertTrue(status.kvm_device_accessible)
        self.assertTrue(status.qemu_available)
        self.assertTrue(status.libvirt_available)
        self.assertTrue(status.remote_app_client_available)
        self.assertTrue(status.libvirt_session_socket_available)
        self.assertIn("guest bridge not configured", status.status_label.lower())
        self.assertIn("does not install packages", status.detail)
        self.assertIn("authenticated RemoteApp handshake", status.detail)

    def test_missing_kvm_device_never_counts_as_host_ready(self) -> None:
        status = self.inspect(kvm_probe=lambda _path: False)

        self.assertEqual(status.state, "kvm_unavailable")
        self.assertFalse(status.host_ready)

    def test_missing_user_libvirt_socket_is_reported_without_starting_a_daemon(self) -> None:
        status = self.inspect(runtime_dir=self.root / "empty-runtime")

        self.assertEqual(status.state, "libvirt_session_unavailable")
        self.assertFalse(status.host_ready)

    def test_missing_required_tool_is_reported(self) -> None:
        (self.system / "xfreerdp3").unlink()
        status = self.inspect()

        self.assertEqual(status.state, "host_tools_missing")
        self.assertIn("FreeRDP 3 (xfreerdp3)", status.missing_tools)
        self.assertFalse(status.remote_app_client_available)
        self.assertFalse(status.host_ready)

    def test_resource_limits_block_the_host_preflight(self) -> None:
        status = self.inspect(
            memory_reader=lambda _path: MIN_AVAILABLE_MEMORY_BYTES - 1,
            disk_usage=lambda _path: SimpleNamespace(free=MIN_FREE_DISK_BYTES - 1),
            cpu_count=lambda: 2,
        )

        self.assertEqual(status.state, "resource_limited")
        self.assertFalse(status.host_ready)
        self.assertIn("6 GiB", status.detail)
        self.assertIn("88 GiB", status.detail)
        self.assertIn("4 logical CPU threads", status.detail)

    def test_missing_qemu_guest_security_tool_blocks_host_preflight(self) -> None:
        (self.system / "swtpm").unlink()
        status = self.inspect()

        self.assertEqual(status.state, "host_tools_missing")
        self.assertIn("swtpm", status.missing_tools)
        self.assertFalse(status.host_ready)

    def test_host_preflight_requires_freerdp_three_stdin_argument_support(self) -> None:
        (self.system / "xfreerdp3").unlink()
        legacy = self.system / "xfreerdp"
        legacy.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
        legacy.chmod(0o700)
        status = self.inspect()

        self.assertEqual(status.state, "host_tools_missing")
        self.assertIn("FreeRDP 3 (xfreerdp3)", status.missing_tools)

    def test_kvm_device_probe_rejects_symlinks(self) -> None:
        target = self.root / "ordinary-file"
        target.write_text("not a device", encoding="utf-8")
        linked = self.root / "kvm-link"
        linked.symlink_to(target)

        self.assertFalse(_probe_kvm_device(linked))

    def test_kvm_device_probe_rejects_non_character_devices(self) -> None:
        ordinary_file = self.root / "not-kvm"
        ordinary_file.write_text("not a device", encoding="utf-8")

        self.assertFalse(_probe_kvm_device(ordinary_file))


if __name__ == "__main__":
    unittest.main()
