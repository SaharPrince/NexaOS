from __future__ import annotations

import json
import socket
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from nexaos_compat_runtime import CompatibilityPlan, NexaCompatError
from nexaos_windows_vm_guest import (
    WindowsVmGuestManager,
    WindowsVmRemoteAppAdapter,
    _validate_windows_iso,
)


class FakeStream:
    def __init__(self):
        self.data = bytearray()
        self.closed = False

    def write(self, value):
        self.data.extend(value)
        return len(value)

    def flush(self):
        return None

    def close(self):
        self.closed = True


class GuestProcess:
    def __init__(self):
        self.stdin = FakeStream()
        self.killed = False

    def kill(self):
        self.killed = True


class WindowsVmGuestManagerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="nexa-windows-managed-vm-")
        self.root = Path(self.temporary.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.system = self.root / "system"
        self.system.mkdir()
        for name in ("qemu-img", "virsh", "virt-viewer"):
            path = self.system / name
            path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            path.chmod(0o700)
        self.iso = self.root / "windows.iso"
        with self.iso.open("wb") as stream:
            stream.truncate(128 * 1024**2)
        self.commands = []
        self.xml = None

        def runner(command, **kwargs):
            self.commands.append((list(command), kwargs))
            if command[0].endswith("qemu-img") and command[1] == "create":
                disk = Path(command[-2])
                disk.write_bytes(b"qcow2-test")
                disk.chmod(0o600)
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if command[0].endswith("qemu-img") and command[1] == "info":
                return SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps({"format": "qcow2", "virtual-size": 80 * 1024**3}),
                    stderr="",
                )
            if command[0].endswith("virsh") and "list" in command:
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if command[0].endswith("virsh") and "define" in command:
                self.xml = Path(command[-1]).read_text(encoding="utf-8")
            if command[0].endswith("virsh") and "domstate" in command:
                return SimpleNamespace(returncode=0, stdout="running\n", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        self.runner = runner
        self.viewer_calls = []
        self.manager = WindowsVmGuestManager(
            home=self.home,
            host_status=SimpleNamespace(
                host_ready=True,
                available_memory_bytes=16 * 1024**3,
                free_disk_bytes=200 * 1024**3,
                logical_cpus=8,
            ),
            system_path=str(self.system),
            process_runner=runner,
            process_spawner=lambda command, **kwargs: self.viewer_calls.append((command, kwargs)),
            iso_validator=lambda _path: True,
            disk_usage=lambda _path: SimpleNamespace(free=200 * 1024**3),
        )

    def tearDown(self):
        self.temporary.cleanup()

    def test_creates_private_efi_secure_boot_tpm2_guest_and_loopback_rdp_port(self):
        profile = self.manager.create_install_guest(
            profile_id="office-main",
            installation_iso=self.iso,
            license_confirmed=True,
        )

        self.assertEqual(profile.domain_name, "nexaos-windows-office-main")
        self.assertTrue(43000 <= profile.rdp_port < 44000)
        self.assertTrue(profile.disk_path.exists())
        self.assertEqual(profile.disk_path.stat().st_mode & 0o777, 0o600)
        metadata = self.manager.storage_root / "office-main.json"
        self.assertEqual(metadata.stat().st_mode & 0o777, 0o600)
        self.assertIn('firmware="efi"', self.xml)
        self.assertIn('name="secure-boot"', self.xml)
        self.assertIn('name="enrolled-keys"', self.xml)
        self.assertIn('model="tpm-crb"', self.xml)
        self.assertIn('version="2.0"', self.xml)
        self.assertIn('type="passt"', self.xml)
        self.assertIn('address="127.0.0.1"', self.xml)
        self.assertIn(f'start="{profile.rdp_port}"', self.xml)
        self.assertIn('to="3389"', self.xml)
        self.assertIn('readonly', self.xml)
        self.assertLess(self.xml.index('dev="hd"'), self.xml.index('dev="cdrom"'))
        self.assertNotIn("filesystem", self.xml.lower())
        self.assertNotIn("hostdev", self.xml.lower())
        self.assertTrue(any("define" in command for command, _ in self.commands))
        self.assertTrue(any("start" in command for command, _ in self.commands))
        virsh_commands = [command for command, _ in self.commands if command[0].endswith("virsh")]
        self.assertTrue(virsh_commands)
        self.assertTrue(all("qemu:///session" in command for command in virsh_commands))

    def test_requires_explicit_license_attestation_before_any_vm_command(self):
        with self.assertRaises(NexaCompatError):
            self.manager.create_install_guest(
                profile_id="office-main",
                installation_iso=self.iso,
                license_confirmed=False,
            )
        self.assertEqual(self.commands, [])

    def test_rejects_symlinked_installation_media(self):
        linked = self.root / "linked.iso"
        linked.symlink_to(self.iso)
        manager = WindowsVmGuestManager(
            home=self.home,
            host_status=SimpleNamespace(host_ready=True, available_memory_bytes=16 * 1024**3, logical_cpus=8),
            system_path=str(self.system),
            process_runner=self.runner,
            iso_validator=_validate_windows_iso,
            disk_usage=lambda _path: SimpleNamespace(free=200 * 1024**3),
        )
        with self.assertRaises(NexaCompatError):
            manager.create_install_guest(
                profile_id="office-main",
                installation_iso=linked,
                license_confirmed=True,
            )

    def test_rejects_resource_overcommit_before_disk_creation(self):
        manager = WindowsVmGuestManager(
            home=self.home,
            host_status=SimpleNamespace(host_ready=True, available_memory_bytes=5 * 1024**3, logical_cpus=1),
            system_path=str(self.system),
            process_runner=self.runner,
            iso_validator=lambda _path: True,
            disk_usage=lambda _path: SimpleNamespace(free=200 * 1024**3),
        )
        with self.assertRaises(NexaCompatError):
            manager.create_install_guest(
                profile_id="office-main",
                installation_iso=self.iso,
                license_confirmed=True,
            )
        self.assertFalse(any(command[0].endswith("qemu-img") for command, _ in self.commands))

    def test_guest_profile_load_checks_metadata_and_disk_identity(self):
        profile = self.manager.create_install_guest(
            profile_id="office-main",
            installation_iso=self.iso,
            license_confirmed=True,
        )
        loaded = self.manager.load_profile("office-main")
        self.assertEqual(loaded, profile)
        metadata = self.manager.storage_root / "office-main.json"
        metadata.chmod(0o644)
        with self.assertRaises(NexaCompatError):
            self.manager.load_profile("office-main")

    def test_finish_installation_ejects_iso_live_and_persistently(self):
        profile = self.manager.create_install_guest(
            profile_id="office-main",
            installation_iso=self.iso,
            license_confirmed=True,
        )
        self.assertTrue(profile.install_media_attached)

        self.manager.finish_installation("office-main")

        eject_command = next(
            command for command, _kwargs in self.commands
            if "change-media" in command
        )
        self.assertIn("sdb", eject_command)
        self.assertIn("--eject", eject_command)
        self.assertIn("--config", eject_command)
        self.assertIn("--live", eject_command)
        self.assertFalse(self.manager.load_profile("office-main").install_media_attached)

    def test_finish_installation_is_idempotent_after_media_was_ejected(self):
        self.manager.create_install_guest(
            profile_id="office-main",
            installation_iso=self.iso,
            license_confirmed=True,
        )
        self.manager.finish_installation("office-main")
        commands_before = len(self.commands)

        self.manager.finish_installation("office-main")

        self.assertEqual(len(self.commands), commands_before)

    def test_finish_installation_uses_config_only_for_a_shut_off_guest(self):
        self.manager.create_install_guest(
            profile_id="office-main",
            installation_iso=self.iso,
            license_confirmed=True,
        )
        self.manager._process_runner = lambda command, **kwargs: (
            self.commands.append((list(command), kwargs))
            or SimpleNamespace(
                returncode=0,
                stdout="shut off\n" if "domstate" in command else "",
                stderr="",
            )
        )
        self.manager.finish_installation("office-main")
        eject_command = next(
            command for command, _kwargs in self.commands
            if "change-media" in command
        )
        self.assertIn("--config", eject_command)
        self.assertNotIn("--live", eject_command)

    def test_guest_status_and_lifecycle_use_only_session_scoped_virsh(self):
        self.manager.create_install_guest(
            profile_id="office-main",
            installation_iso=self.iso,
            license_confirmed=True,
        )
        self.assertEqual(self.manager.guest_state("office-main"), "running")
        self.manager.shutdown_guest("office-main")
        command, _kwargs = self.commands[-1]
        self.assertIn("shutdown", command)
        self.assertIn("qemu:///session", command)


class WindowsVmRemoteAppAdapterTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="nexa-freerdp-")
        self.root = Path(self.temporary.name)
        self.executable = self.root / "xfreerdp3"
        self.executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.executable.chmod(0o700)
        self.auth_calls = []
        self.process = GuestProcess()

        def runner(command, **kwargs):
            self.auth_calls.append((list(command), kwargs))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        self.adapter = WindowsVmRemoteAppAdapter(
            freerdp_executable=self.executable,
            process_runner=runner,
            process_spawner=lambda command, **kwargs: self.process,
            home=self.root,
        )

    def tearDown(self):
        self.temporary.cleanup()

    def test_credentials_use_stdin_argument_stream_not_process_argv(self):
        auth = self.adapter.authenticate(
            profile_id="office-main",
            port=43321,
            username="test-user",
            password="private password",
            trust_on_first_use=True,
        )
        command, kwargs = self.auth_calls[0]
        self.assertEqual(command, [str(self.executable), "/args-from:stdin"])
        self.assertNotIn("private password", " ".join(command))
        self.assertIn(b"/p:private password\n", kwargs["input"])
        self.assertIn(b"/sec:nla\n", kwargs["input"])
        self.assertIn(b"/cert:tofu\n", kwargs["input"])
        self.assertIn(b"/clipboard:direction-to:off,files-to:off\n", kwargs["input"])
        self.assertIn(b"/auth-only\n", kwargs["input"])
        self.assertEqual(auth.profile_id, "office-main")

    def test_requires_explicit_certificate_trust_and_valid_server_published_alias(self):
        with self.assertRaises(NexaCompatError):
            self.adapter.authenticate(
                profile_id="office-main",
                port=43321,
                username="user",
                password="pass",
                trust_on_first_use=False,
            )
        with self.assertRaises(NexaCompatError):
            self.adapter._credential_arguments(
                port=43321,
                username="user",
                password="pass",
                domain=None,
                trust_on_first_use=True,
                app_alias="||cmd.exe /c something",
            )

    def test_published_app_requires_ready_vm_policy_plan_and_writes_credentials_to_stdin(self):
        profile = SimpleNamespace(profile_id="office-main", rdp_port=43321)
        auth = self.adapter.authenticate(
            profile_id="office-main",
            port=43321,
            username="test-user",
            password="private password",
            trust_on_first_use=True,
        )
        plan = CompatibilityPlan("ready", "windows_vm", None, True)
        self.adapter.launch_published_app(
            profile=profile,
            authentication=auth,
            plan=plan,
            app_alias="||OfficeWord",
            username="test-user",
            password="private password",
            trust_on_first_use=True,
        )
        self.assertEqual(self.process.stdin.data and self.process.stdin.closed, True)
        self.assertIn(b"/app:program:||OfficeWord\n", self.process.stdin.data)
        self.assertIn(b"/clipboard:direction-to:off,files-to:off\n", self.process.stdin.data)
        self.assertIn(b"/p:private password\n", self.process.stdin.data)
        self.assertTrue(self.process.stdin.closed)

    def test_launch_windows_application_blocks_unknown_anticheat_before_authentication(self):
        profile = SimpleNamespace(profile_id="office-main", rdp_port=43321)

        class FakeGuestManager:
            home = self.root

            @staticmethod
            def load_profile(_profile_id):
                return profile

            @staticmethod
            def guest_state(_profile_id):
                return "running"

        client = SimpleNamespace(
            plan_windows_workload=lambda **_kwargs: self.fail("Blocked policy must not reach the planner.")
        )
        with self.assertRaisesRegex(NexaCompatError, "not requiring anti-cheat"):
            self.adapter.launch_windows_application(
                client=client,
                guest_manager=FakeGuestManager(),
                profile_id="office-main",
                app_alias="||OfficeWord",
                username="user",
                password="secret",
                trust_on_first_use=True,
            )
        self.assertEqual(self.auth_calls, [])

    def test_launch_windows_application_blocks_direct3d_before_authentication(self):
        profile = SimpleNamespace(profile_id="office-main", rdp_port=43321)

        class FakeGuestManager:
            home = self.root

            @staticmethod
            def load_profile(_profile_id):
                return profile

            @staticmethod
            def guest_state(_profile_id):
                return "running"

        client = SimpleNamespace(
            plan_windows_workload=lambda **_kwargs: self.fail("Blocked graphics must not reach the planner.")
        )
        with self.assertRaisesRegex(NexaCompatError, "no verified Direct3D GPU path"):
            self.adapter.launch_windows_application(
                client=client,
                guest_manager=FakeGuestManager(),
                profile_id="office-main",
                app_alias="||OfficeWord",
                username="user",
                password="secret",
                trust_on_first_use=True,
                anti_cheat="not_required",
                graphics="direct3d12",
            )
        self.assertEqual(self.auth_calls, [])

    def test_rejects_non_vm_or_blocked_plans(self):
        profile = SimpleNamespace(profile_id="office-main", rdp_port=43321)
        auth = self.adapter.authenticate(
            profile_id="office-main",
            port=43321,
            username="user",
            password="pass",
            trust_on_first_use=True,
        )
        for plan in (
            CompatibilityPlan("backend_unavailable", None, None, False),
            CompatibilityPlan("ready", "wine", "none", True),
        ):
            with self.assertRaises(NexaCompatError):
                self.adapter.launch_published_app(
                    profile=profile,
                    authentication=auth,
                    plan=plan,
                    app_alias="||OfficeWord",
                    username="user",
                    password="pass",
                    trust_on_first_use=True,
                )


if __name__ == "__main__":
    unittest.main()
