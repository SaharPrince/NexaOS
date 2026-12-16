from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace

from nexaos_prefix_manager import PrefixManagerError, WinePrefixManager


class FakeRunner:
    def __init__(self, returncode: int = 0, stdout: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.raise_timeout = False
        self.fail_command: str | None = None
        self.calls: list[tuple[list[str], dict]] = []

    def __call__(self, command, **kwargs):
        self.calls.append((list(command), kwargs))
        if self.raise_timeout:
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        code = 1 if self.fail_command == command[-1] else self.returncode
        return SimpleNamespace(returncode=code, stdout=self.stdout)


class FakeMonoRuntimeManager:
    def __init__(self, installer: Path) -> None:
        self.installer = installer

    def verified_wine_mono_payload(self) -> Path:
        return self.installer


class WinePrefixManagerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="nexaos-prefix-test-")
        self.root = Path(self.temporary.name) / "prefixes"
        self.wineboot = Path(self.temporary.name) / "wineboot"
        self.wineserver = Path(self.temporary.name) / "wineserver"
        self.wine = Path(self.temporary.name) / "wine"
        self.winecfg = Path(self.temporary.name) / "winecfg"
        self.launch_calls: list[tuple[list[str], dict]] = []
        for executable in (self.wineboot, self.wineserver, self.wine, self.winecfg):
            executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            executable.chmod(0o700)
        self.runner = FakeRunner()
        self.manager = WinePrefixManager(
            root=self.root,
            wineboot_path=self.wineboot,
            wineserver_path=self.wineserver,
            wine_path=self.wine,
            winecfg_path=self.winecfg,
            runner=self.runner,
            launcher=self._record_launch,
        )

    def _record_launch(self, command, **kwargs):
        self.launch_calls.append((list(command), kwargs))
        return SimpleNamespace(pid=1234)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_create_initializes_only_system_wineboot_and_records_managed_prefix(self) -> None:
        prefix = self.manager.create("Office-Test", "win64")
        self.assertEqual(prefix.name, "Office-Test")
        self.assertEqual(prefix.architecture, "win64")
        self.assertEqual(prefix.state, "ready")
        self.assertTrue(prefix.path.is_dir())
        self.assertEqual(prefix.path.stat().st_mode & 0o777, 0o700)
        marker = json.loads((prefix.path / ".nexaos-prefix.json").read_text(encoding="utf-8"))
        self.assertEqual(marker["managed_by"], "NexaOS")
        self.assertEqual(marker["state"], "ready")
        self.assertEqual(len(self.runner.calls), 1)
        command, options = self.runner.calls[0]
        self.assertEqual(command, [str(self.wineboot), "--init"])
        self.assertEqual(options["env"]["WINEPREFIX"], str(prefix.path))
        self.assertEqual(options["env"]["WINEARCH"], "win64")
        self.assertNotIn("DISPLAY", options["env"])

    def test_new_prefix_installs_the_verified_shared_wine_mono_runtime(self) -> None:
        installer = Path(self.temporary.name) / "wine-mono-10.4.1-x86.msi"
        installer.write_bytes(b"verified MSI fixture")
        manager = WinePrefixManager(
            root=self.root,
            wineboot_path=self.wineboot,
            wineserver_path=self.wineserver,
            wine_path=self.wine,
            winecfg_path=self.winecfg,
            runner=self.runner,
            launcher=self._record_launch,
            runtime_manager=FakeMonoRuntimeManager(installer),
        )

        prefix = manager.create("Mono-Ready", "win32")

        self.assertEqual(prefix.state, "ready")
        self.assertEqual(len(self.runner.calls), 2)
        command, options = self.runner.calls[1]
        self.assertEqual(
            command,
            [str(self.wine), "msiexec", "/i", str(installer), "/qn", "/norestart"],
        )
        self.assertEqual(options["env"]["WINEPREFIX"], str(prefix.path))
        self.assertEqual(options["env"]["WINEARCH"], "win32")
        self.assertEqual(options["timeout"], 180)

    def test_wine_mono_install_failure_marks_prefix_failed(self) -> None:
        installer = Path(self.temporary.name) / "wine-mono-10.4.1-x86.msi"
        installer.write_bytes(b"verified MSI fixture")
        self.runner.fail_command = "/norestart"
        manager = WinePrefixManager(
            root=self.root,
            wineboot_path=self.wineboot,
            wineserver_path=self.wineserver,
            wine_path=self.wine,
            winecfg_path=self.winecfg,
            runner=self.runner,
            runtime_manager=FakeMonoRuntimeManager(installer),
        )

        with self.assertRaisesRegex(PrefixManagerError, "Wine Mono runtime could not be installed"):
            manager.create("Mono-Failed")

        self.assertEqual(manager.list_prefixes()[0].state, "failed")
        self.assertTrue((self.root / "Mono-Failed" / ".nexaos-prefix.json").is_file())

    def test_verify_graphics_runtime_accepts_wined3d_fallback(self) -> None:
        prefix = self.manager.create("Graphics-WineD3D")
        marker = json.loads(
            (prefix.path / ".nexaos-prefix.json").read_text(encoding="utf-8")
        )
        self.assertEqual(marker["graphics"]["direct3d9_to11"], "wined3d")

        self.manager.verify_graphics_runtime(prefix.name, "direct3d9_to11")

    def test_d3d8_dxvk_requires_d3d8_and_its_d3d9_dependency_in_both_architectures(self) -> None:
        prefix = self.manager.create("Graphics-D3D8")
        marker_path = prefix.path / ".nexaos-prefix.json"
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        marker["graphics"]["direct3d9_to11"] = "dxvk"
        marker_path.write_text(json.dumps(marker), encoding="utf-8")
        marker_path.chmod(0o600)

        windows = prefix.path / "drive_c" / "windows"
        directories = [windows / "system32", windows / "syswow64"]
        for directory in directories:
            directory.mkdir(parents=True)
        for directory in directories:
            (directory / "d3d9.dll").write_bytes(b"verified DXVK D3D9 fixture")

        with self.assertRaisesRegex(PrefixManagerError, "missing d3d8.dll"):
            self.manager.verify_graphics_runtime(prefix.name, "direct3d8_to11")

        for directory in directories:
            (directory / "d3d8.dll").write_bytes(b"verified DXVK D3D8 fixture")
        self.manager.verify_graphics_runtime(prefix.name, "direct3d8_to11")

    def test_vkd3d_runtime_requires_per_prefix_dlls_and_shared_dxgi(self) -> None:
        prefix = self.manager.create("Graphics-VKD3D")
        marker_path = prefix.path / ".nexaos-prefix.json"
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        marker["graphics"] = {
            "direct3d9_to11": "dxvk",
            "direct3d12": "vkd3d-proton-3.2",
        }
        marker_path.write_text(json.dumps(marker), encoding="utf-8")
        marker_path.chmod(0o600)

        system32 = prefix.path / "drive_c" / "windows" / "system32"
        syswow64 = prefix.path / "drive_c" / "windows" / "syswow64"
        system32.mkdir(parents=True)
        syswow64.mkdir(parents=True)
        with self.assertRaisesRegex(PrefixManagerError, "missing dxgi.dll"):
            self.manager.verify_graphics_runtime(prefix.name, "direct3d12")

        for directory in (system32, syswow64):
            for dll in ("dxgi.dll", "d3d12.dll", "d3d12core.dll"):
                (directory / dll).write_bytes(b"verified runtime fixture")

        self.manager.verify_graphics_runtime(prefix.name, "direct3d12")

    def test_missing_prefix_graphics_record_fails_closed(self) -> None:
        prefix = self.manager.create("Graphics-Missing")
        marker_path = prefix.path / ".nexaos-prefix.json"
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        marker.pop("graphics", None)
        marker_path.write_text(json.dumps(marker), encoding="utf-8")
        marker_path.chmod(0o600)

        with self.assertRaisesRegex(PrefixManagerError, "no verified graphics setup record"):
            self.manager.verify_graphics_runtime(prefix.name, "direct3d9_to11")

    def test_lists_only_valid_managed_prefixes(self) -> None:
        created = self.manager.create("Game-Test", "win32")
        unmanaged = self.root / "not-managed"
        unmanaged.mkdir()
        (unmanaged / "user-data").write_text("keep", encoding="utf-8")
        listed = self.manager.list_prefixes()
        self.assertEqual([item.name for item in listed], ["Game-Test"])
        self.assertEqual(listed[0].architecture, "win32")
        self.assertEqual(listed[0].path, created.path)

    def test_rejects_invalid_names_architectures_and_duplicates(self) -> None:
        for name in ("", ".", "..", "../outside", "nested/name", "with space", "-start"):
            with self.subTest(name=name), self.assertRaises(PrefixManagerError):
                self.manager.create(name)
        with self.assertRaises(PrefixManagerError):
            self.manager.create("bad-arch", "arm64")
        self.manager.create("existing")
        with self.assertRaises(PrefixManagerError):
            self.manager.create("existing")

    def test_inspect_reports_runtime_storage_and_managed_prefix_metadata(self) -> None:
        prefix = self.manager.create("Inspect-Me", "win32")
        payload = prefix.path / "drive_c" / "users" / "nexa" / "settings.dat"
        payload.parent.mkdir(parents=True)
        payload.write_bytes(b"nexaos-prefix-fixture")
        external = Path(self.temporary.name) / "outside-data"
        external.mkdir()
        (external / "must-not-count.bin").write_bytes(b"outside")
        (prefix.path / "external-link").symlink_to(external, target_is_directory=True)
        self.runner.stdout = "wine-10.0 (Debian 10.0~repack-1)"
        details = self.manager.inspect("Inspect-Me")
        self.assertEqual(details.name, "Inspect-Me")
        self.assertEqual(details.architecture, "win32")
        self.assertEqual(details.state, "ready")
        self.assertEqual(details.wine_version, "wine-10.0 (Debian 10.0~repack-1)")
        marker_size = (prefix.path / ".nexaos-prefix.json").stat().st_size
        self.assertEqual(details.size_bytes, len(b"nexaos-prefix-fixture") + marker_size)
        self.assertGreater(details.free_bytes, 0)
        command, options = self.runner.calls[-1]
        self.assertEqual(command, [str(self.wine), "--version"])
        self.assertEqual(options["env"]["WINEPREFIX"], str(prefix.path))
        self.assertEqual(options["timeout"], 10)
        self.assertNotIn("DISPLAY", options["env"])

    def test_repair_updates_managed_prefix_and_preserves_application_data(self) -> None:
        prefix = self.manager.create("Repair-Me", "win32")
        payload = prefix.path / "drive_c" / "users" / "nexa" / "keep.dat"
        payload.parent.mkdir(parents=True)
        payload.write_text("preserve", encoding="utf-8")

        repaired = self.manager.repair("Repair-Me")

        self.assertEqual(repaired.state, "ready")
        self.assertEqual(repaired.architecture, "win32")
        self.assertEqual(payload.read_text(encoding="utf-8"), "preserve")
        self.assertEqual(self.runner.calls[-2][0], [str(self.wineserver), "-k"])
        self.assertEqual(self.runner.calls[-1][0], [str(self.wineboot), "--update"])
        self.assertEqual(self.runner.calls[-1][1]["env"]["WINEARCH"], "win32")
        self.assertEqual(self.manager.list_prefixes()[0].state, "ready")
        repaired_marker = json.loads(
            (prefix.path / ".nexaos-prefix.json").read_text(encoding="utf-8")
        )
        self.assertEqual(repaired_marker["graphics"]["direct3d9_to11"], "wined3d")

    def test_repair_failure_marks_prefix_failed_without_deleting_data(self) -> None:
        prefix = self.manager.create("Repair-Fail")
        payload = prefix.path / "keep.dat"
        payload.write_text("preserve", encoding="utf-8")
        self.runner.fail_command = "--update"

        with self.assertRaises(PrefixManagerError):
            self.manager.repair("Repair-Fail")

        self.assertEqual(payload.read_text(encoding="utf-8"), "preserve")
        self.assertEqual(self.manager.list_prefixes()[0].state, "failed")

    def test_repair_rejects_unmanaged_directory(self) -> None:
        self.root.mkdir(mode=0o700)
        (self.root / "not-managed").mkdir()
        with self.assertRaises(PrefixManagerError):
            self.manager.repair("not-managed")

    def test_open_configuration_uses_only_system_winecfg_and_selected_prefix(self) -> None:
        prefix = self.manager.create("Configure-Me", "win32")
        session = {
            "DISPLAY": ":77",
            "XAUTHORITY": "/tmp/nexaos-test-xauthority",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            "PULSE_SERVER": "unix:/run/user/1000/pulse/native",
            "SECRET_TEST_VALUE": "must-not-be-forwarded",
        }
        with patch.dict(os.environ, session, clear=True):
            self.manager.open_configuration("Configure-Me")

        self.assertEqual(len(self.launch_calls), 1)
        command, options = self.launch_calls[0]
        self.assertEqual(command, [str(self.winecfg)])
        self.assertEqual(options["env"]["WINEPREFIX"], str(prefix.path))
        self.assertEqual(options["env"]["WINEARCH"], "win32")
        self.assertEqual(options["env"]["DISPLAY"], ":77")
        self.assertEqual(options["env"]["XAUTHORITY"], "/tmp/nexaos-test-xauthority")
        self.assertEqual(options["env"]["DBUS_SESSION_BUS_ADDRESS"], "unix:path=/run/user/1000/bus")
        self.assertNotIn("SECRET_TEST_VALUE", options["env"])
        self.assertEqual(options["stdin"], subprocess.DEVNULL)
        self.assertEqual(options["stdout"], subprocess.DEVNULL)
        self.assertEqual(options["stderr"], subprocess.DEVNULL)
        self.assertTrue(options["close_fds"])
        self.assertTrue(options["start_new_session"])

    def test_open_configuration_rejects_prefix_that_is_not_ready(self) -> None:
        prefix = self.manager.create("Not-Ready")
        marker_path = prefix.path / ".nexaos-prefix.json"
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        marker["state"] = "failed"
        marker_path.write_text(json.dumps(marker), encoding="utf-8")

        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaises(PrefixManagerError):
                self.manager.open_configuration("Not-Ready")
        self.assertEqual(self.launch_calls, [])

    def test_open_configuration_requires_a_graphical_session(self) -> None:
        self.manager.create("No-Display")
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(PrefixManagerError, "No graphical display"):
                self.manager.open_configuration("No-Display")
        self.assertEqual(self.launch_calls, [])

    def test_open_configuration_rejects_unmanaged_prefix(self) -> None:
        self.root.mkdir(mode=0o700)
        (self.root / "not-managed").mkdir()
        with patch.dict(os.environ, {"DISPLAY": ":77"}, clear=True):
            with self.assertRaises(PrefixManagerError):
                self.manager.open_configuration("not-managed")
        self.assertEqual(self.launch_calls, [])

    def test_inspect_rejects_unmanaged_prefix(self) -> None:
        self.root.mkdir(mode=0o700)
        (self.root / "unmanaged").mkdir()
        with self.assertRaises(PrefixManagerError):
            self.manager.inspect("unmanaged")

    def test_remove_refuses_unmanaged_directory_and_preserves_its_contents(self) -> None:
        self.root.mkdir(mode=0o700)
        unmanaged = self.root / "important-data"
        unmanaged.mkdir()
        sentinel = unmanaged / "keep.txt"
        sentinel.write_text("preserve", encoding="utf-8")
        with self.assertRaises(PrefixManagerError):
            self.manager.remove("important-data")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "preserve")

    def test_remove_deletes_managed_prefix_without_following_child_symlinks(self) -> None:
        prefix = self.manager.create("Remove-Me")
        external = Path(self.temporary.name) / "outside"
        external.mkdir()
        sentinel = external / "keep.txt"
        sentinel.write_text("preserve", encoding="utf-8")
        (prefix.path / "external-link").symlink_to(external, target_is_directory=True)
        self.manager.remove("Remove-Me")
        self.assertFalse(prefix.path.exists())
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "preserve")
        self.assertEqual(len(self.runner.calls), 2)
        self.assertEqual(self.runner.calls[-1][0], [str(self.wineserver), "-k"])

    def test_reset_recreates_clean_prefix_with_original_architecture(self) -> None:
        prefix = self.manager.create("Reset-Me", "win32")
        (prefix.path / "application-data").mkdir()
        (prefix.path / "application-data" / "settings.dat").write_text("old", encoding="utf-8")
        reset = self.manager.reset("Reset-Me")
        self.assertEqual(reset.architecture, "win32")
        self.assertEqual(reset.state, "ready")
        self.assertFalse((reset.path / "application-data").exists())
        self.assertEqual(len(self.runner.calls), 3)
        self.assertEqual(self.runner.calls[1][0], [str(self.wineserver), "-k"])
        self.assertEqual(self.runner.calls[2][0], [str(self.wineboot), "--init"])

    def test_wineboot_failure_marks_prefix_failed_and_does_not_claim_success(self) -> None:
        self.runner.returncode = 1
        with self.assertRaises(PrefixManagerError):
            self.manager.create("Failed")
        listed = self.manager.list_prefixes()
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0].state, "failed")

    def test_wineboot_timeout_marks_prefix_failed_for_recovery(self) -> None:
        self.runner.raise_timeout = True
        with self.assertRaises(PrefixManagerError):
            self.manager.create("Timed-Out")
        listed = self.manager.list_prefixes()
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0].name, "Timed-Out")
        self.assertEqual(listed[0].state, "failed")

    def test_rejects_symlink_as_prefix_directory(self) -> None:
        self.root.mkdir(mode=0o700)
        external = Path(self.temporary.name) / "external-prefix"
        external.mkdir()
        (external / ".nexaos-prefix.json").write_text("{}", encoding="utf-8")
        (self.root / "linked-prefix").symlink_to(external, target_is_directory=True)
        self.assertEqual(self.manager.list_prefixes(), ())
        with self.assertRaises((OSError, PrefixManagerError)):
            self.manager.remove("linked-prefix")
        self.assertTrue(external.is_dir())

    def test_rejects_symlinked_managed_root(self) -> None:
        external = Path(self.temporary.name) / "real-root"
        external.mkdir()
        link = Path(self.temporary.name) / "root-link"
        link.symlink_to(external, target_is_directory=True)
        manager = WinePrefixManager(
            root=link,
            wineboot_path=self.wineboot,
            wineserver_path=self.wineserver,
            runner=self.runner,
        )
        with self.assertRaises(OSError):
            manager.create("blocked")

    def test_rejects_tampered_marker(self) -> None:
        prefix = self.manager.create("Tampered")
        marker = prefix.path / ".nexaos-prefix.json"
        data = json.loads(marker.read_text(encoding="utf-8"))
        data["name"] = "another-prefix"
        marker.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(self.manager.list_prefixes(), ())
        with self.assertRaises(PrefixManagerError):
            self.manager.remove("Tampered")


if __name__ == "__main__":
    unittest.main()
